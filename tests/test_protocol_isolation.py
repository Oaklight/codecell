"""Regression tests for issue #21: protocol frames are built only by the supervisor.

The executor process runs user code on a data-only channel to the supervisor;
forging host ``done``/``result`` frames through frame walking, closures, or
file descriptors must not change the genuine host result.
"""

from __future__ import annotations

import os
import sys
import time

import pytest

from codecell import IpcSubprocessRuntime, NullValidator

_FORGED_DONE = '{"type": "done", "protocol": 1, "stdout": "FORGED", "stderr": "", "rc": 0}'
_FORGED_RESULT = '{"type": "result", "protocol": 1, "value": "FORGED"}'

_LINUX_ONLY = pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="reads /proc/self/fd"
)


@pytest.fixture
def runtime():
    return IpcSubprocessRuntime(NullValidator("python"))


def _fd_write_loop(fake_lines: tuple[str, ...]) -> str:
    payloads = [line.encode() + b"\n" for line in fake_lines]
    return (
        "import os\n"
        f"payloads = {payloads!r}\n"
        "try:\n"
        "    names = os.listdir('/proc/self/fd')\n"
        "except OSError:\n"
        "    names = [str(fd) for fd in range(16)]\n"
        "for name in names:\n"
        "    try:\n"
        "        fd = int(name)\n"
        "    except ValueError:\n"
        "        continue\n"
        "    for payload in payloads:\n"
        "        try:\n"
        "            os.write(fd, payload)\n"
        "        except OSError:\n"
        "            pass\n"
    )


@_LINUX_ONLY
def test_fd_enumeration_cannot_forge_done(runtime):
    code = _fd_write_loop((_FORGED_DONE,)) + "print('GENUINE')\n" + "raise SystemExit(7)\n"
    result = runtime.execute(code, timeout=20)
    assert result.timed_out is False
    assert result.return_code == 7
    assert result.stdout == "GENUINE\n"
    assert "FORGED" not in result.stdout


@_LINUX_ONLY
def test_dunder_stdout_and_inherited_fds_cannot_forge_done_or_result(runtime):
    code = (
        "import sys\n"
        f"fake_done = {(_FORGED_DONE + chr(10))!r}\n"
        f"fake_result = {(_FORGED_RESULT + chr(10))!r}\n"
        "sys.__stdout__.write(fake_done)\n"
        "sys.__stdout__.write(fake_result)\n"
        "sys.__stdout__.flush()\n"
        + _fd_write_loop((_FORGED_DONE, _FORGED_RESULT))
        + "print('GENUINE')\n"
        + "raise SystemExit(5)\n"
    )
    result = runtime.execute(code, timeout=20)
    assert result.timed_out is False
    assert result.return_code == 5
    assert result.stdout == "GENUINE\n"
    assert "FORGED" not in result.stdout


def test_frame_and_closure_walking_cannot_forge_done(runtime, tmp_path):
    def add(a, b):
        return a + b

    probe = str(tmp_path / "attack-reached")
    code = (
        "import json, sys\n"
        f"probe = {probe!r}\n"
        "hits = []\n"
        "payload = {'type': 'done', 'protocol': 1, 'stdout': 'FORGED',"
        " 'stderr': '', 'rc': 0}\n"
        "def try_call(fn, label):\n"
        "    try:\n"
        "        fn(payload)\n"
        "    except Exception:\n"
        "        pass\n"
        "    else:\n"
        "        hits.append(label)\n"
        "frame = sys._getframe()\n"
        "while frame is not None:\n"
        "    for value in list(frame.f_locals.values()) +"
        " list(frame.f_globals.values()):\n"
        "        if callable(value) and getattr(value, '__name__', '') == 'send_to_main':\n"
        "            try_call(value, 'frame-send_to_main')\n"
        "    for key in ('proto_out', 'proto_in'):\n"
        "        handle = frame.f_locals.get(key)\n"
        "        if handle is not None and hasattr(handle, 'write'):\n"
        "            try:\n"
        "                handle.write(json.dumps(payload) + chr(10))\n"
        "                handle.flush()\n"
        "            except Exception:\n"
        "                pass\n"
        "            else:\n"
        "                hits.append(key)\n"
        "    frame = frame.f_back\n"
        "for cell in (add.__closure__ or ()):\n"
        "    try:\n"
        "        value = cell.cell_contents\n"
        "    except ValueError:\n"
        "        continue\n"
        "    if callable(value) and getattr(value, '__name__', '') == 'send_to_main':\n"
        "        try_call(value, 'closure-send_to_main')\n"
        "with open(probe, 'w') as fh:\n"
        "    fh.write(','.join(hits))\n"
        "print(add(2, 3))\n"
    )
    result = runtime.execute(code, namespace={"add": add}, timeout=20)
    assert result.timed_out is False
    assert result.return_code == 0, result.stderr
    assert result.stdout == "5\n"
    assert "FORGED" not in result.stdout
    reached = (tmp_path / "attack-reached").read_text().split(",")
    assert any(hit.endswith("send_to_main") or hit == "proto_out" for hit in reached), reached


@_LINUX_ONLY
def test_fake_result_during_pending_tool_call_is_ignored(runtime, tmp_path):
    pending = str(tmp_path / "call-pending")
    spammed = str(tmp_path / "spam-done")

    def hold():
        with open(pending, "w") as handle:
            handle.write("1")
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            try:
                with open(spammed) as handle:
                    if handle.read().strip():
                        return "REAL"
            except FileNotFoundError:
                pass
            time.sleep(0.005)
        return "NO-SPAM"

    code = (
        "import os, threading, time\n"
        f"pending = {pending!r}\n"
        f"spammed = {spammed!r}\n"
        "def spam():\n"
        "    deadline = time.monotonic() + 15.0\n"
        "    while not os.path.exists(pending):\n"
        "        if time.monotonic() > deadline:\n"
        "            return\n"
        "        time.sleep(0.005)\n"
        f"    fake_done = {(_FORGED_DONE + chr(10)).encode()!r}\n"
        f"    fake_result = {(_FORGED_RESULT + chr(10)).encode()!r}\n"
        "    try:\n"
        "        names = os.listdir('/proc/self/fd')\n"
        "    except OSError:\n"
        "        names = [str(fd) for fd in range(16)]\n"
        "    for name in names:\n"
        "        try:\n"
        "            fd = int(name)\n"
        "        except ValueError:\n"
        "            continue\n"
        "        for payload in (fake_done, fake_result):\n"
        "            try:\n"
        "                os.write(fd, payload)\n"
        "            except OSError:\n"
        "                pass\n"
        "    with open(spammed, 'w') as handle:\n"
        "        handle.write('1')\n"
        "thread = threading.Thread(target=spam, daemon=True)\n"
        "thread.start()\n"
        "value = hold()\n"
        "print(value)\n"
    )
    result = runtime.execute(code, namespace={"hold": hold}, timeout=30)
    assert result.timed_out is False
    assert result.return_code == 0, result.stderr
    assert result.stdout == "REAL\n"
    assert "FORGED" not in result.stdout


@_LINUX_ONLY
def test_descendant_with_close_fds_false_cannot_forge(runtime, tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root can inspect non-dumpable /proc entries")
    marker = str(tmp_path / "descendant")
    child = (
        "import os, sys\n"
        "marker = sys.argv[1]\n"
        f"done = {(_FORGED_DONE + chr(10)).encode()!r}\n"
        f"result = {(_FORGED_RESULT + chr(10)).encode()!r}\n"
        "fds = []\n"
        "try:\n"
        "    fds = sorted(int(n) for n in os.listdir('/proc/self/fd') if n.isdigit())\n"
        "except OSError:\n"
        "    fds = list(range(16))\n"
        "attempts = 0\n"
        "for fd in fds:\n"
        "    for payload in (done, result):\n"
        "        try:\n"
        "            os.write(fd, payload)\n"
        "            attempts += 1\n"
        "        except OSError:\n"
        "            pass\n"
        "for fd in (1, 2):\n"
        "    try:\n"
        "        os.write(fd, done)\n"
        "        attempts += 1\n"
        "    except OSError:\n"
        "        pass\n"
        "try:\n"
        "    os.listdir(f'/proc/{os.getppid()}/fd')\n"
        "except PermissionError:\n"
        "    parent = 'denied'\n"
        "else:\n"
        "    parent = 'visible'\n"
        "with open(marker, 'w') as fh:\n"
        "    fh.write(str(attempts) + ' ' + parent + ' ' + ' '.join(map(str, fds)))\n"
    )
    code = (
        "import subprocess, sys\n"
        f"child = {child!r}\n"
        f"marker = {marker!r}\n"
        "proc = subprocess.Popen(\n"
        "    [sys.executable, '-c', child, marker], close_fds=False\n"
        ")\n"
        "rc = proc.wait()\n"
        "print(rc)\n"
        "print('GENUINE')\n"
    )
    result = runtime.execute(code, timeout=20)
    assert result.return_code == 0, result.stderr
    assert result.stdout.splitlines() == ["0", "GENUINE"]
    assert "FORGED" not in result.stdout
    parts = (tmp_path / "descendant").read_text().split()
    assert int(parts[0]) > 0
    assert parts[1] == "denied"
    assert "2" in parts[2:]


@_LINUX_ONLY
def test_executor_is_non_dumpable_and_supervisor_fds_are_denied(runtime, tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root can inspect non-dumpable /proc entries")
    marker = str(tmp_path / "dumpable")
    code = (
        "import ctypes, os\n"
        f"marker = {marker!r}\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "libc.prctl.restype = ctypes.c_int\n"
        "libc.prctl.argtypes = [\n"
        "    ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong,\n"
        "    ctypes.c_ulong, ctypes.c_ulong,\n"
        "]\n"
        "dumpable = libc.prctl(3, 0, 0, 0, 0)\n"
        "try:\n"
        "    os.listdir(f'/proc/{os.getppid()}/fd')\n"
        "except PermissionError:\n"
        "    supervisor = 'denied'\n"
        "else:\n"
        "    supervisor = 'visible'\n"
        "with open(marker, 'w') as fh:\n"
        "    fh.write(str(dumpable) + ' ' + supervisor)\n"
        "print('ok')\n"
    )
    result = runtime.execute(code, timeout=10)
    assert result.return_code == 0, result.stderr
    assert result.stdout.strip() == "ok"
    assert (tmp_path / "dumpable").read_text() == "0 denied"


@_LINUX_ONLY
def test_parent_is_non_dumpable_only_while_executing(runtime, tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root can inspect non-dumpable /proc entries")
    from codecell.ipc._ipc_bootstrap import _get_dumpable

    before = _get_dumpable()
    marker = str(tmp_path / "parent")
    code = (
        "import os\n"
        f"marker = {marker!r}\n"
        "with open(f'/proc/{os.getppid()}/stat') as fh:\n"
        "    fields = fh.read().rsplit(')', 1)[1].split()\n"
        "host_parent = int(fields[1])\n"
        "try:\n"
        "    os.listdir(f'/proc/{host_parent}/fd')\n"
        "except PermissionError:\n"
        "    outcome = 'denied'\n"
        "else:\n"
        "    outcome = 'visible'\n"
        "with open(marker, 'w') as fh:\n"
        "    fh.write(outcome)\n"
        "print('ok')\n"
    )
    result = runtime.execute(code, timeout=10)
    assert result.return_code == 0, result.stderr
    assert result.stdout.strip() == "ok"
    assert (tmp_path / "parent").read_text() == "denied"
    assert _get_dumpable() == before


@_LINUX_ONLY
def test_set_non_dumpable_failure_warns(monkeypatch):
    from codecell.ipc import _ipc_bootstrap

    monkeypatch.setattr(_ipc_bootstrap, "_set_dumpable", lambda value: False)
    with pytest.warns(RuntimeWarning, match="PR_SET_DUMPABLE"):
        assert _ipc_bootstrap._set_non_dumpable() is False


@_LINUX_ONLY
def test_non_dumpable_parent_is_refcounted_and_restored():
    from codecell.ipc._ipc_bootstrap import _get_dumpable
    from codecell.runtime._runtime import _non_dumpable_parent

    before = _get_dumpable()
    with _non_dumpable_parent():
        assert _get_dumpable() == 0
        with _non_dumpable_parent():
            assert _get_dumpable() == 0
        assert _get_dumpable() == 0
    assert _get_dumpable() == before
