"""Regression tests for issue #21: protocol frames are built only by the supervisor.

The executor process runs user code on a data-only channel to the supervisor;
forging host ``done``/``result`` frames through frame walking, closures, or
file descriptors must not change the genuine host result.
"""

from __future__ import annotations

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


def test_frame_and_closure_walking_cannot_forge_done(runtime):
    def add(a, b):
        return a + b

    code = (
        "import json, sys\n"
        "payload = {'type': 'done', 'protocol': 1, 'stdout': 'FORGED',"
        " 'stderr': '', 'rc': 0}\n"
        "def try_call(fn):\n"
        "    try:\n"
        "        fn(payload)\n"
        "    except Exception:\n"
        "        pass\n"
        "frame = sys._getframe()\n"
        "while frame is not None:\n"
        "    for value in list(frame.f_locals.values()) +"
        " list(frame.f_globals.values()):\n"
        "        if callable(value) and getattr(value, '__name__', '') == 'send_to_main':\n"
        "            try_call(value)\n"
        "    for key in ('proto_out', 'proto_in'):\n"
        "        handle = frame.f_locals.get(key)\n"
        "        if handle is not None and hasattr(handle, 'write'):\n"
        "            try:\n"
        "                handle.write(json.dumps(payload) + chr(10))\n"
        "                handle.flush()\n"
        "            except Exception:\n"
        "                pass\n"
        "    frame = frame.f_back\n"
        "for cell in (add.__closure__ or ()):\n"
        "    try:\n"
        "        value = cell.cell_contents\n"
        "    except ValueError:\n"
        "        continue\n"
        "    if callable(value) and getattr(value, '__name__', '') == 'send_to_main':\n"
        "        try_call(value)\n"
        "print(add(2, 3))\n"
    )
    result = runtime.execute(code, namespace={"add": add}, timeout=20)
    assert result.timed_out is False
    assert result.return_code == 0, result.stderr
    assert result.stdout == "5\n"
    assert "FORGED" not in result.stdout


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
