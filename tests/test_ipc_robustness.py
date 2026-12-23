"""Robustness tests for IpcSubprocessRuntime: streaming, timeouts, failures."""

from __future__ import annotations

import contextvars
import pickle
import subprocess
import sys
import threading
import time

import pytest

import codecell.runtime._runtime as runtime_module
from codecell import (
    MAX_OUTPUT_BYTES,
    CodeResult,
    IpcSubprocessRuntime,
    NullValidator,
    ToolError,
)
from codecell.ipc._ipc_bootstrap import _StreamingStdout
from codecell.ipc._wire import CodecError, clip_utf8, loads
from codecell.runtime._runtime import TRUNCATION_MARKER

# Overall timeouts below are generous on purpose: they only bound the test, and
# the assertions never depend on the child starting within a fixed time.
_STARTUP_SLACK = 3.0


@pytest.fixture
def runtime():
    return IpcSubprocessRuntime(NullValidator("python"))


def _fake_child(monkeypatch, script: str) -> None:
    """Run *script* instead of the real bootstrap, to speak a hand-written protocol."""
    monkeypatch.setattr(
        runtime_module, "_bootstrap_command", lambda: [sys.executable, "-c", script]
    )


# ---------------------------------------------------------------------------
# A1: streamed, capped stdout
# ---------------------------------------------------------------------------


def test_large_stdout_is_capped_with_marker(runtime):
    result = runtime.execute("print('x' * 2_000_000)", timeout=20)
    assert result.return_code == 0
    assert result.stdout.endswith(TRUNCATION_MARKER)
    assert len(result.stdout.encode()) == MAX_OUTPUT_BYTES + len(TRUNCATION_MARKER)
    assert result.stdout.startswith("xxxx")


def test_stdout_exactly_at_cap_has_no_marker(runtime):
    code = f"import sys\nsys.stdout.write('y' * {MAX_OUTPUT_BYTES})"
    result = runtime.execute(code, timeout=10)
    assert result.return_code == 0
    assert result.stdout == "y" * MAX_OUTPUT_BYTES


def test_many_small_prints_keep_order_around_tool_calls(runtime):
    def tag(n):
        return n

    code = "for i in range(50):\n    print('a', i)\n    tag(i)\nprint('end')"
    result = runtime.execute(code, namespace={"tag": tag}, timeout=20)
    assert result.return_code == 0, result.stderr
    lines = result.stdout.splitlines()
    assert lines[0] == "a 0"
    assert lines[-1] == "end"
    assert len(lines) == 51


def test_multibyte_stdout_is_truncated_on_character_boundary(runtime):
    result = runtime.execute("print('é' * 100_000)", timeout=20)
    assert result.stdout.endswith(TRUNCATION_MARKER)
    body = result.stdout[: -len(TRUNCATION_MARKER)]
    assert set(body) == {"é"}


def test_multibyte_stdout_cap_counts_bytes(runtime):
    result = runtime.execute("print('é' * 100_000)", timeout=20)
    body = result.stdout[: -len(TRUNCATION_MARKER)]
    assert len(body.encode()) <= MAX_OUTPUT_BYTES
    assert len(body.encode()) >= MAX_OUTPUT_BYTES - 1


def test_clip_utf8_counts_bytes():
    assert clip_utf8("abc", 10) == "abc"
    assert clip_utf8("abcdef", 4) == "abcd"
    clipped = clip_utf8("é" * 10, 5)  # 2 bytes each: 2 whole characters + 1 cut
    assert clipped.startswith("éé")
    assert len(clipped.encode()) <= 5 + 2


# ---------------------------------------------------------------------------
# A1b: the stdout replacement in the child
# ---------------------------------------------------------------------------


def test_streaming_stdout_rejects_bytes_without_poisoning_state():
    sent: list[dict] = []
    stream = _StreamingStdout(sent.append, MAX_OUTPUT_BYTES)
    stream.write("before\n")
    with pytest.raises(TypeError):
        stream.write(b"x")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        stream.write(None)  # type: ignore[arg-type]
    stream.write("after")
    stream.flush()
    assert [m["data"] for m in sent] == ["before\n", "after"]


def test_bytes_write_in_user_code_keeps_done_frame(runtime):
    code = (
        "import sys\n"
        "try:\n"
        "    sys.stdout.write(b'x')\n"
        "except TypeError:\n"
        "    print('caught')\n"
        "print('still-fine')\n"
    )
    result = runtime.execute(code, timeout=20)
    assert result.return_code == 0, result.stderr
    assert result.stdout.splitlines() == ["caught", "still-fine"]


def test_uncaught_bytes_write_reports_traceback_not_a_lost_done(runtime):
    result = runtime.execute("import sys\nsys.stdout.write(b'x')", timeout=20)
    assert result.return_code == 1
    assert "TypeError" in result.stderr
    assert "without sending a result" not in result.stderr


def test_child_stderr_in_done_is_bounded_tail_first(runtime):
    result = runtime.execute("raise RuntimeError('e' * 300_000 + 'THE-END')", timeout=30)
    assert result.return_code == 1
    assert "THE-END" in result.stderr  # the tail (traceback end) is what survives
    assert len(result.stderr.encode()) <= MAX_OUTPUT_BYTES + len(TRUNCATION_MARKER) + 1


# ---------------------------------------------------------------------------
# A2: partial output on timeout
# ---------------------------------------------------------------------------


def test_timeout_returns_partial_stdout_and_stderr(runtime):
    code = (
        "import sys, time\n"
        "print('partial-out')\n"
        "sys.stderr.write('partial-err\\n')\n"
        "sys.stderr.flush()\n"
        "time.sleep(60)"
    )
    result = runtime.execute(code, timeout=_STARTUP_SLACK)
    assert result.timed_out is True
    assert result.return_code == -1
    assert "partial-out" in result.stdout
    assert "partial-err" in result.stderr
    assert result.timeout_tool is None


# ---------------------------------------------------------------------------
# A3: exit without done
# ---------------------------------------------------------------------------


def test_os_exit_zero_is_a_failure(runtime):
    result = runtime.execute("import os\nprint('before')\nos._exit(0)", timeout=10)
    assert result.return_code != 0
    assert result.timed_out is False
    assert "without sending a result" in result.stderr
    assert "status 0" in result.stderr
    assert "before" in result.stdout


def test_os_exit_code_is_kept(runtime):
    result = runtime.execute("import os\nos._exit(5)", timeout=10)
    assert result.return_code == 5
    assert "status 5" in result.stderr


@pytest.mark.skipif(sys.platform == "win32", reason="SIGKILL is POSIX-only")
def test_signal_kill_names_the_signal(runtime):
    code = "import os, signal\nos.kill(os.getpid(), signal.SIGKILL)"
    result = runtime.execute(code, timeout=10)
    assert result.return_code == -9
    assert result.timed_out is False
    assert "signal 9" in result.stderr
    assert "SIGKILL" in result.stderr


# ---------------------------------------------------------------------------
# A4: stdin write failures
# ---------------------------------------------------------------------------


def test_broken_pipe_on_init_returns_failure(monkeypatch, runtime):
    _fake_child(monkeypatch, "import sys; sys.exit(3)")
    code = "x = 'padding' * 200_000"  # larger than a pipe buffer
    result = runtime.execute(code, timeout=10)
    assert isinstance(result, CodeResult)
    assert result.return_code != 0
    assert result.timed_out is False
    assert "without sending a result" in result.stderr


def test_broken_pipe_on_reply_returns_failure(monkeypatch, runtime):
    """The child closes its stdin but keeps stdout open, so the reply write hits EPIPE.

    The child stays alive (sleeping) after closing fd 0, which proves the
    failure comes from the write, not from the child having exited.  The
    tool sleeps 0.5 s so the close happens before the reply is written; that
    gap is not startup-dependent, because the clock starts at the call.
    """
    script = (
        "import sys, json, os, time\n"
        "sys.stdin.readline()\n"
        "print(json.dumps({'type': 'call', 'protocol': 1, 'tool': 't',"
        " 'args': [], 'kwargs': {}}), flush=True)\n"
        "os.close(0)\n"
        "time.sleep(60)\n"
    )
    _fake_child(monkeypatch, script)

    def slow_tool():
        time.sleep(0.5)
        return "x" * 500_000

    result = runtime.execute("pass", namespace={"t": slow_tool}, timeout=_STARTUP_SLACK * 3)
    assert result.return_code != 0
    assert result.timed_out is False
    assert "Could not write to the child" in result.stderr
    assert "was still running" in result.stderr


def test_write_failure_still_tears_down(monkeypatch, runtime):
    torn_down = []
    real = runtime_module._terminate_group

    def spy(proc, *args, **kwargs):
        torn_down.append(proc.pid)
        return real(proc, *args, **kwargs)

    monkeypatch.setattr(runtime_module, "_terminate_group", spy)
    _fake_child(monkeypatch, "import sys; sys.exit(0)")
    result = runtime.execute("y = 'padding' * 200_000", timeout=10)
    assert result.return_code != 0
    assert torn_down


# ---------------------------------------------------------------------------
# A5: malformed call frames
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "frame",
    [
        "{'type': 'call', 'protocol': 1, 'tool': 't', 'args': 5, 'kwargs': {}}",
        "{'type': 'call', 'protocol': 1, 'tool': 't', 'args': [], 'kwargs': []}",
        "{'type': 'call', 'protocol': 1, 'args': [], 'kwargs': {}}",
        "{'type': 'call', 'protocol': 1, 'tool': 7, 'args': [], 'kwargs': {}}",
    ],
)
def test_malformed_call_gets_an_error_reply(monkeypatch, runtime, frame):
    script = (
        "import sys, json\n"
        "sys.stdin.readline()\n"
        f"print(json.dumps({frame}), flush=True)\n"
        "reply = json.loads(sys.stdin.readline())\n"
        "print(json.dumps({'type': 'done', 'protocol': 1,"
        " 'stdout': reply.get('error_type', 'NONE'), 'stderr': '', 'rc': 0}), flush=True)\n"
    )
    _fake_child(monkeypatch, script)
    result = runtime.execute("pass", timeout=10)
    assert result.timed_out is False
    assert result.return_code == 0
    assert result.stdout == "MalformedCall"


# ---------------------------------------------------------------------------
# B1: timeout during a slow tool
# ---------------------------------------------------------------------------


def test_timeout_fires_during_slow_tool(runtime):
    release = threading.Event()
    finished = threading.Event()

    def slow():
        release.wait(30)
        finished.set()
        return 1

    start = time.monotonic()
    try:
        result = runtime.execute(
            "print('before')\nslow()\nprint('after')",
            namespace={"slow": slow},
            timeout=_STARTUP_SLACK,
        )
        elapsed = time.monotonic() - start
        assert result.timed_out is True
        assert result.return_code == -1
        assert result.timeout_tool == "slow"
        assert "before" in result.stdout
        assert "after" not in result.stdout
        assert elapsed < 10, f"execute() waited {elapsed:.1f}s for the tool"
        assert not finished.is_set()  # the tool thread was abandoned, not awaited
    finally:
        release.set()


def test_abandoned_tool_thread_may_finish_later(runtime):
    release = threading.Event()
    done = threading.Event()

    def slow():
        release.wait(30)
        done.set()

    try:
        result = runtime.execute("slow()", namespace={"slow": slow}, timeout=_STARTUP_SLACK)
        assert result.timed_out is True
        assert result.timeout_tool == "slow"
        assert not done.is_set()
    finally:
        release.set()
    assert done.wait(10)  # documented: the tool may run to completion


# ---------------------------------------------------------------------------
# B2: tool_timeout and max_tool_calls
# ---------------------------------------------------------------------------


def test_tool_timeout_errors_the_call_and_child_continues(runtime):
    release = threading.Event()

    def slow():
        release.wait(30)
        return "late"

    def fast():
        return "fast"

    code = (
        "try:\n"
        "    slow()\n"
        "except RuntimeError as exc:\n"
        "    print('caught', exc.error_type)\n"
        "print(fast())\n"
    )
    try:
        result = runtime.execute(
            code, namespace={"slow": slow, "fast": fast}, timeout=15, tool_timeout=0.5
        )
    finally:
        release.set()
    assert result.timed_out is False
    assert result.return_code == 0, result.stderr
    assert result.stdout.splitlines() == ["caught ToolTimeout", "fast"]


def test_late_result_of_abandoned_call_is_discarded(runtime):
    """slow() times out at 0.5 s, then finishes at 0.8 s while other() is in flight.

    other() runs from about 0.5 s to 1.1 s and is within tool_timeout, so its
    own value must arrive and slow's late value must not.
    """

    def slow():
        time.sleep(0.8)
        return "late"

    def other():
        time.sleep(0.6)
        return "other"

    code = "try:\n    slow()\nexcept RuntimeError:\n    pass\nprint(other())\n"
    result = runtime.execute(
        code, namespace={"slow": slow, "other": other}, timeout=30, tool_timeout=0.7
    )
    assert result.timed_out is False
    assert result.return_code == 0, result.stderr
    assert result.stdout.strip() == "other"


def test_max_tool_calls_limits_calls(runtime):
    calls = []

    def ping():
        calls.append(1)
        return "pong"

    code = (
        "out = []\n"
        "for _ in range(4):\n"
        "    try:\n"
        "        out.append(ping())\n"
        "    except RuntimeError as exc:\n"
        "        out.append(exc.error_type)\n"
        "print(out)\n"
    )
    result = runtime.execute(code, namespace={"ping": ping}, timeout=15, max_tool_calls=2)
    assert result.return_code == 0, result.stderr
    assert result.stdout.strip() == "['pong', 'pong', 'ToolCallLimit', 'ToolCallLimit']"
    assert len(calls) == 2


def test_max_tool_calls_zero_blocks_every_call(runtime):
    called = []
    result = runtime.execute(
        "try:\n    f()\nexcept RuntimeError:\n    print('blocked')",
        namespace={"f": lambda: called.append(1)},
        timeout=10,
        max_tool_calls=0,
    )
    assert result.stdout.strip() == "blocked"
    assert not called


def test_limits_default_to_off(runtime):
    result = runtime.execute(
        "print(sum(f() for _ in range(30)))", namespace={"f": lambda: 1}, timeout=15
    )
    assert result.stdout.strip() == "30"


@pytest.mark.parametrize(
    "kwargs",
    [{"max_tool_calls": -1}, {"tool_timeout": -1.0}, {"tool_timeout": 0}, {"tool_timeout": 0.0}],
)
def test_negative_limits_are_rejected(runtime, kwargs):
    with pytest.raises(ValueError):
        runtime.execute("pass", **kwargs)


# ---------------------------------------------------------------------------
# B3: typed tool errors
# ---------------------------------------------------------------------------


def test_tool_error_attributes_and_runtime_error_compat(runtime):
    def boom(x):
        raise ValueError("bad " + str(x))

    code = (
        "try:\n"
        "    boom(3)\n"
        "except RuntimeError as exc:\n"
        "    print(type(exc).__name__, isinstance(exc, RuntimeError))\n"
        "    print(exc.tool, exc.error_type, exc.message)\n"
        "    print(str(exc))\n"
    )
    result = runtime.execute(code, namespace={"boom": boom}, timeout=10)
    assert result.return_code == 0, result.stderr
    lines = result.stdout.splitlines()
    assert lines[0] == "ToolError True"
    assert lines[1] == "boom ValueError bad 3"
    assert lines[2] == "Tool boom failed: ValueError: bad 3"


def test_uncaught_tool_error_traceback(runtime):
    def boom():
        raise KeyError("k")

    result = runtime.execute("boom()", namespace={"boom": boom}, timeout=10)
    assert result.return_code == 1
    assert "Tool boom failed: KeyError:" in result.stderr


def test_tool_error_class_contract():
    err = ToolError("t", "msg", "ValueError")
    assert isinstance(err, RuntimeError)
    assert (err.tool, err.error_type, err.message) == ("t", "ValueError", "msg")
    assert str(err) == "Tool t failed: ValueError: msg"
    plain = ToolError("t", "just text")
    assert plain.error_type is None
    assert str(plain) == "Tool t failed: just text"
    clone = pickle.loads(pickle.dumps(err))
    assert (clone.tool, clone.error_type, clone.message) == ("t", "ValueError", "msg")


# ---------------------------------------------------------------------------
# Protocol v1 compatibility with frames that lack the new fields
# ---------------------------------------------------------------------------


def test_parent_accepts_old_child_done_with_stdout(monkeypatch, runtime):
    script = (
        "import sys, json\n"
        "sys.stdin.readline()\n"
        "print(json.dumps({'type': 'done', 'protocol': 1, 'stdout': 'old-style\\n',"
        " 'stderr': '', 'rc': 0}), flush=True)\n"
    )
    _fake_child(monkeypatch, script)
    result = runtime.execute("pass", timeout=10)
    assert result.stdout == "old-style\n"
    assert result.return_code == 0


def test_old_parent_error_reply_without_typed_fields(monkeypatch):
    """The real child must handle an error `result` with only `error`."""
    parent = (
        "import sys, json\n"
        "init = {'type': 'init', 'protocol': 1, 'tools': {'t': None},"
        " 'code': \"try:\\n    t()\\nexcept RuntimeError as e:\\n"
        '    print(type(e).__name__, e.error_type, e)\\n"}\n'
        "import subprocess\n"
        "p = subprocess.Popen([sys.executable, '-c', BOOT],"
        " stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)\n"
        "p.stdin.write(json.dumps(init) + '\\n'); p.stdin.flush()\n"
        "out = ''\n"
        "for line in p.stdout:\n"
        "    m = json.loads(line)\n"
        "    if m['type'] == 'call':\n"
        "        p.stdin.write(json.dumps({'type': 'result', 'protocol': 1,"
        " 'error': 'ValueError: nope'}) + '\\n'); p.stdin.flush()\n"
        "    elif m['type'] == 'out':\n"
        "        out += m['data']\n"
        "    elif m['type'] == 'done':\n"
        "        break\n"
        "sys.stdout.write(out)\n"
    )
    parent = f"BOOT = {runtime_module._bootstrap_command()[2]!r}\n" + parent
    proc = subprocess.run(
        [sys.executable, "-c", parent], capture_output=True, text=True, timeout=30, check=False
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "ToolError None Tool t failed: ValueError: nope"


def test_unknown_tool_reply_has_no_error_type(monkeypatch, runtime):
    script = (
        "import sys, json\n"
        "sys.stdin.readline()\n"
        "print(json.dumps({'type': 'call', 'protocol': 1, 'tool': 'nope',"
        " 'args': [], 'kwargs': {}}), flush=True)\n"
        "reply = json.loads(sys.stdin.readline())\n"
        "print(json.dumps({'type': 'done', 'protocol': 1,"
        " 'stdout': reply['error'] + '|' + str('error_type' in reply),"
        " 'stderr': '', 'rc': 0}), flush=True)\n"
    )
    _fake_child(monkeypatch, script)
    result = runtime.execute("pass", timeout=10)
    assert result.stdout == "Unknown tool: nope|False"


# ---------------------------------------------------------------------------
# Review follow-ups: messages, context, ToolError, codec
# ---------------------------------------------------------------------------


def test_tool_timeout_message_does_not_repeat_the_tool_name(runtime):
    release = threading.Event()

    def slow():
        release.wait(30)

    code = (
        "try:\n    slow()\nexcept ToolError as exc:\n    print(exc.message)\n    print(str(exc))\n"
    )
    try:
        result = runtime.execute(code, namespace={"slow": slow}, timeout=30, tool_timeout=0.5)
    finally:
        release.set()
    assert result.return_code == 0, result.stderr
    message, full = result.stdout.splitlines()
    assert "slow" not in message
    assert full.count("slow") == 1


def test_toolerror_is_available_without_an_import(runtime):
    def boom():
        raise ValueError("nope")

    code = "try:\n    boom()\nexcept ToolError as exc:\n    print(exc.error_type)\n"
    result = runtime.execute(code, namespace={"boom": boom}, timeout=20)
    assert result.stdout.strip() == "ValueError"


def test_huge_tool_exception_message_is_truncated(runtime):
    def boom():
        raise ValueError("m" * 200_000)

    code = "try:\n    boom()\nexcept ToolError as exc:\n    print(len(exc.message))\n"
    result = runtime.execute(code, namespace={"boom": boom}, timeout=20)
    assert result.return_code == 0, result.stderr
    assert int(result.stdout) <= 4096 + len(TRUNCATION_MARKER)


def test_context_variables_reach_the_tool(runtime):
    var: contextvars.ContextVar[str] = contextvars.ContextVar("codecell_test_var")
    var.set("from-caller")

    def read():
        return var.get("missing")

    result = runtime.execute("print(read())", namespace={"read": read}, timeout=20)
    assert result.stdout.strip() == "from-caller"


def test_bad_decimal_tag_raises_codec_error():
    with pytest.raises(CodecError):
        loads('{"$codecell": "decimal", "value": "not-a-number"}')
