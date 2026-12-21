"""Supervisor process and shared IPC bootstrap helpers.

:class:`IpcSubprocessRuntime` starts this module with ``python -c`` as the
trusted **supervisor**.  The supervisor owns the host protocol channel (fds
0/1 on start), speaks protocol v1 to the parent, and runs no user code.

The supervisor starts a separate **executor** process
(``codecell._ipc_executor``) for the user's code and relays between the two.
The executor inherits only pipes to the supervisor (stdin/stdout/stderr of
the Popen; ``close_fds=True``), never the host protocol descriptors.  After
executor start those data pipes are relocated above 256 and fds 0/1 are
pointed at ``os.devnull`` before user code runs.

Internal channel
----------------

Executor -> supervisor frames carry data only (``kind`` is distinct from the
host frame ``type``):

    {"kind": "out",   "protocol": 1, "data": "3\\n"}
    {"kind": "call",  "protocol": 1, "tool": "add", "args": [1], "kwargs": {}}
    {"kind": "final", "protocol": 1, "rc": 0, "stderr": ""}

Supervisor -> executor frames:

    {"kind": "init",   "protocol": 1, "tools": {"add": "doc"}, "code": "..."}
    {"kind": "result", "protocol": 1, "value": 3}  # host ``result`` fields
    {"kind": "eof",    "protocol": 1}

The supervisor validates the internal frames and is the only process that
writes host frames: ``out``, ``call``, and exactly one supervisor-built
``done``.  User code can still write arbitrary bytes to its internal data
fds, but it cannot express a host ``done`` or a host ``result``: host-shaped
frames (``{"type": ...}``) on the internal channel are ignored.  Payloads of
relayed calls and results are moved as raw JSON (plain ``json`` parsing, no
codec decode/re-encode) so tagged values keep their bytes and decode exactly
once on the receiving side.

Host protocol (unchanged, protocol v1):

    Main -> Sub:  {"type": "init", "protocol": 1, "tools": ..., "code": "..."}
    Sub  -> Main: {"type": "call", "protocol": 1, "tool": "add", "args": [1], "kwargs": {}}
    Main -> Sub:  {"type": "result", "protocol": 1, "value": 3}
    Sub  -> Main: {"type": "out", "protocol": 1, "data": "3\\n"}
    Sub  -> Main: {"type": "done", "protocol": 1, "stdout": "", "stderr": "", "rc": 0}

Captured stdout streams in bounded ``out`` frames (flushed per line, per
8 KiB, before every ``call`` and before ``done``); the executor stops sending
once it has sent more than ``MAX_OUTPUT_BYTES``.  An error ``result`` may
carry ``error_type`` and ``error_message``; the stub then raises
:class:`codecell.ToolError`.  Frames without them still work.  Values are
encoded by :mod:`codecell._wire`; an unencodable argument or result raises
``CodecError`` rather than being reported as a tool failure.  A child-side
call lock serializes calls from user threads.

Process boundary
----------------

The host protocol fds live only in the supervisor, which is marked
non-dumpable on Linux (``prctl(PR_SET_DUMPABLE, 0)``) so the executor cannot
open them through ``/proc/<supervisor>/fd``.  The executor is also marked
non-dumpable so its own descendants cannot open the executor's data fds.  An
executor with the same uid can still signal the supervisor (or the parent)
and kill it; the host then observes a failure, never a forged success.  It
can also inspect its own ``/proc/self`` state, like any same-uid process.
This is a process separation, not a sandbox: resource limits, filesystem,
network, and environment remain the caller's.

The supervisor emits a host ``done`` for every path: the executor's final
status, or an executor that exits without one (``os._exit``, a fatal signal,
or a destroyed channel), using the same failure wording as before.  A
timeout or host cancellation kills the whole process group (supervisor,
executor, and in-group descendants); on Windows only the direct child of the
host is signalled.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import queue
import signal
import subprocess
import sys
import threading
from collections.abc import Callable
from typing import Any

from ._wire import (
    MAX_TOOL_VALUE_BYTES,
    PROTOCOL_VERSION,
    CodecError,
    clip_utf8,
    dumps,
    loads,
)

_OUT_CHUNK_CHARS = 8192
_HIGH_FD_START = 256
_HIGH_FD_SEARCH = 256

#: Internal supervisor/executor protocol version (distinct from host frames).
INTERNAL_PROTOCOL_VERSION = 1
KIND_INIT = "init"
KIND_OUT = "out"
KIND_CALL = "call"
KIND_FINAL = "final"
KIND_RESULT = "result"
KIND_EOF = "eof"

_EXIT_WAIT_SECONDS = 1.0
_EXECUTOR_ATEXIT_SECONDS = 1.7
_STDERR_CHUNK = 65_536


def _fd_limit() -> int:
    """Return the soft ``RLIMIT_NOFILE``, or a conservative fallback."""
    try:
        import resource
    except ImportError:  # Windows
        return 2048
    try:
        soft, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
    except OSError:
        return 2048
    if soft == resource.RLIM_INFINITY:
        return 4096
    return int(soft)


def _move_to_high_fd(fd: int) -> int:
    """Relocate *fd* to a free descriptor above ``_HIGH_FD_START``.

    The search is bounded by the process's ``RLIMIT_NOFILE``; if no candidate
    is available the original descriptor is kept so the channel still works.
    The relocated descriptor is non-inheritable, so a spawned grandchild
    cannot write to the channel through ``close_fds=False``.
    """
    limit = _fd_limit()
    start = min(_HIGH_FD_START, max(3, limit // 2))
    end = min(start + _HIGH_FD_SEARCH, limit)
    for candidate in range(start, end):
        try:
            os.fstat(candidate)
        except OSError:
            try:
                os.dup2(fd, candidate, inheritable=False)
            except OSError:
                continue
            os.close(fd)
            return candidate
    return fd


def _reserve_protocol_channel() -> tuple[io.TextIOWrapper, io.TextIOWrapper]:
    """Move protocol I/O off fds 0/1 and redirect those fds to devnull.

    Used by both processes: the supervisor moves its host protocol fds, and
    the executor moves its data pipes to the supervisor.  After this returns,
    code that reaches fd 0/1 reads or writes ``os.devnull``.
    """
    in_fd = _move_to_high_fd(os.dup(0))
    out_fd = _move_to_high_fd(os.dup(1))
    devnull = os.open(os.devnull, os.O_RDWR)
    try:
        os.dup2(devnull, 0)
        os.dup2(devnull, 1)
    finally:
        os.close(devnull)
    return (
        os.fdopen(in_fd, "r", encoding="utf-8", newline="\n"),
        os.fdopen(out_fd, "w", encoding="utf-8", newline="\n", buffering=1),
    )


def _set_non_dumpable() -> None:
    """Mark this process non-dumpable on Linux (best effort, no deps)."""
    if not sys.platform.startswith("linux"):
        return
    try:
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
    except (OSError, ImportError):
        return
    pr_set_dumpable = 4
    with contextlib.suppress(Exception):
        libc.prctl(pr_set_dumpable, 0, 0, 0, 0)


def _tail_utf8(text: str, max_bytes: int) -> str:
    """Keep the last *max_bytes* UTF-8 bytes of *text* (the traceback end)."""
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text
    return encoded[-max_bytes:].decode("utf-8", errors="ignore")


def _exit_code(exc: BaseException) -> int:
    """Map a caught ``BaseException`` to a process-style exit code.

    Integer codes are reduced modulo 256 to match how a real process
    exposes them; ``-1`` therefore becomes 255 and never collides with
    ``CodeResult``'s timeout sentinel.
    """
    if isinstance(exc, SystemExit):
        code = exc.code
        if code is None:
            return 0
        if isinstance(code, int):
            return code % 256
        return 1
    if isinstance(exc, KeyboardInterrupt):
        return 130
    return 1


class _StreamingStdout(io.TextIOBase):
    """``sys.stdout`` replacement that streams internal ``out`` frames.

    Text is buffered and flushed on a newline, at ``_OUT_CHUNK_CHARS``,
    and on demand.  ``close()`` is a no-op: user code may close
    ``sys.stdout`` and the output so far must still reach the caller.
    The limit counts UTF-8 bytes.  After more than ``limit`` bytes were
    sent the rest is dropped.  A character cut by the limit is sent as
    U+FFFD (see :func:`codecell._wire.clip_utf8`).  Writing a non-``str``
    raises ``TypeError`` and leaves the buffer untouched.
    """

    def __init__(self, send: Callable[[dict], None], limit: int) -> None:
        self._send = send
        self._limit = limit
        self._sent = 0
        self._parts: list[str] = []
        self._size = 0
        self._lock = threading.Lock()
        self._dead = False

    def writable(self) -> bool:
        return True

    @property
    def closed(self) -> bool:
        return False

    def close(self) -> None:
        pass

    def write(self, text: str) -> int:
        if not isinstance(text, str):
            raise TypeError(f"write() argument must be str, not {type(text).__name__}")
        count = len(text)
        with self._lock:
            self._parts.append(text)
            self._size += count
            if self._size >= _OUT_CHUNK_CHARS or "\n" in text:
                self._flush_locked()
        return count

    def flush(self) -> None:
        with self._lock:
            self._flush_locked()

    def _flush_locked(self) -> None:
        data = "".join(self._parts)
        self._parts = []
        self._size = 0
        if not data or self._dead:
            return
        room = self._limit + 1 - self._sent
        if room <= 0:
            return
        data = clip_utf8(data, room)
        self._sent += len(data.encode("utf-8", errors="replace"))
        for start in range(0, len(data), _OUT_CHUNK_CHARS):
            try:
                self._send(
                    {
                        "kind": KIND_OUT,
                        "protocol": INTERNAL_PROTOCOL_VERSION,
                        "data": data[start : start + _OUT_CHUNK_CHARS],
                    }
                )
            except (OSError, ValueError):
                self._dead = True
                return


class _HostGone(Exception):
    """The host protocol channel could not be written."""


class _ExecutorWriteFailed(Exception):
    """Forwarding a result to the executor failed."""

    def __init__(self, cause: BaseException) -> None:
        super().__init__(str(cause))
        self.cause = cause


def _executor_command() -> list[str]:
    """Run the executor bootstrap from the supervisor's own package tree."""
    package_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    code = (
        "import sys; "
        f"sys.path.insert(0, {package_root!r}); "
        "from codecell._ipc_executor import main; main()"
    )
    return [sys.executable, "-c", code]


def _json_line(msg: dict[str, Any], *, max_bytes: int | None = None) -> str:
    """Serialize a supervisor frame (raw JSON, no codec transformation)."""
    try:
        text = json.dumps(msg)
    except (TypeError, ValueError, OverflowError, RecursionError) as exc:
        raise CodecError(f"cannot encode value on the wire: {type(exc).__name__}: {exc}") from exc
    if max_bytes is not None:
        size = len(text.encode("utf-8"))
        if size > max_bytes:
            raise CodecError(f"encoded payload is {size} bytes, limit is {max_bytes} bytes")
    return text


def _parse_internal_frame(line: str) -> dict[str, Any] | None:
    """Return a valid executor data frame, or ``None`` for junk/unknown."""
    try:
        msg = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(msg, dict):
        return None
    if msg.get("protocol") != INTERNAL_PROTOCOL_VERSION:
        return None
    if msg.get("kind") not in (KIND_OUT, KIND_CALL, KIND_FINAL):
        return None
    return msg


def _forward_stderr(fd: int) -> None:
    """Copy the executor's OS stderr pipe to the supervisor's stderr."""
    try:
        while True:
            chunk = os.read(fd, _STDERR_CHUNK)
            if not chunk:
                return
            view = memoryview(chunk)
            while view:
                written = os.write(2, view)
                if written <= 0:
                    return
                view = view[written:]
    except (OSError, ValueError):
        return


def _stop_executor(proc: subprocess.Popen[str], *, linger: bool) -> None:
    """Finish the executor: grace on a normal finish, else terminate it."""
    if proc.poll() is None and linger:
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=_EXECUTOR_ATEXIT_SECONDS)
    if proc.poll() is not None:
        return
    with contextlib.suppress(OSError):
        proc.terminate()
    try:
        proc.wait(timeout=_EXIT_WAIT_SECONDS)
        return
    except subprocess.TimeoutExpired:
        pass
    with contextlib.suppress(OSError):
        proc.kill()
    with contextlib.suppress(subprocess.TimeoutExpired, OSError):
        proc.wait(timeout=_EXIT_WAIT_SECONDS)


def _describe_executor_exit(rc: int) -> str:
    if rc < 0:
        try:
            name = f" ({signal.Signals(-rc).name})"
        except ValueError:
            name = ""
        return f"Child process was killed by signal {-rc}{name} without sending a result\n"
    return f"Child process exited with status {rc} without sending a result\n"


def _supervise(
    proc: subprocess.Popen[str],
    proto_in: io.TextIOBase,
    write_host_line: Callable[[str], None],
    max_output_bytes: int,
) -> bool:
    """Relay between host, executor, and tool calls.

    Returns:
        ``True`` when a terminal ``final`` frame was received (the caller
        should let the executor finish its own shutdown), ``False`` when the
        supervisor synthesized a failure or the host closed the channel.
    """
    assert proc.stdin is not None
    assert proc.stdout is not None

    events: queue.Queue[tuple[str, Any]] = queue.Queue()

    def read_host() -> None:
        try:
            while True:
                line = proto_in.readline()  # type: ignore[attr-defined]
                if not line:
                    break
                events.put(("host", line))
        except (OSError, ValueError):
            pass
        events.put(("host_eof", None))

    def read_exec() -> None:
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                events.put(("exec", line))
        except (OSError, ValueError):
            pass
        events.put(("exec_eof", None))

    threading.Thread(target=read_host, name="codecell-host-reader", daemon=True).start()
    threading.Thread(target=read_exec, name="codecell-exec-reader", daemon=True).start()

    out_sent = 0
    inflight = False
    host_closed = False

    def send_exec_text(text: str) -> None:
        try:
            assert proc.stdin is not None
            proc.stdin.write(text + "\n")
            proc.stdin.flush()
        except (OSError, ValueError) as exc:
            raise _ExecutorWriteFailed(exc) from exc

    def send_exec_msg(msg: dict[str, Any]) -> None:
        send_exec_text(_json_line(msg))

    def send_host_msg(msg: dict[str, Any], *, max_bytes: int | None = None) -> None:
        write_host_line(_json_line(msg, max_bytes=max_bytes))

    def forward_out(data: str) -> None:
        nonlocal out_sent
        room = max_output_bytes + 1 - out_sent
        if not data or room <= 0:
            return
        piece = clip_utf8(data, room)
        out_sent += len(piece.encode("utf-8", errors="replace"))
        for start in range(0, len(piece), _OUT_CHUNK_CHARS):
            send_host_msg(
                {
                    "type": "out",
                    "protocol": PROTOCOL_VERSION,
                    "data": piece[start : start + _OUT_CHUNK_CHARS],
                }
            )

    def send_failure(message: str, rc: int) -> None:
        send_host_msg(
            {
                "type": "done",
                "protocol": PROTOCOL_VERSION,
                "stdout": "",
                "stderr": message,
                "rc": rc,
            }
        )

    def executor_without_final() -> None:
        rc = proc.poll()
        if rc is None:
            try:
                rc = proc.wait(timeout=_EXIT_WAIT_SECONDS)
            except subprocess.TimeoutExpired:
                _stop_executor(proc, linger=False)
                send_failure("Child process was still running and was terminated\n", 1)
                return
        if rc < 0:
            send_failure(_describe_executor_exit(rc), rc)
        else:
            send_failure(_describe_executor_exit(rc), rc if rc else 1)

    def forward_host_result(line: str) -> None:
        try:
            msg = json.loads(line)
        except (ValueError, RecursionError):
            msg = None
        if not isinstance(msg, dict):
            send_exec_msg(
                {
                    "kind": KIND_RESULT,
                    "protocol": INTERNAL_PROTOCOL_VERSION,
                    "error": "host sent a malformed result frame",
                    "error_kind": "codec",
                }
            )
            return
        internal = {key: value for key, value in msg.items() if key not in ("type", "kind")}
        internal["kind"] = KIND_RESULT
        send_exec_msg(internal)

    def send_call(msg: dict[str, Any]) -> None:
        tool_name = msg.get("tool")
        args = msg.get("args", [])
        kwargs = msg.get("kwargs", {})
        if (
            not isinstance(tool_name, str)
            or not isinstance(args, list)
            or not isinstance(kwargs, dict)
        ):
            raise CodecError("malformed call frame")
        host_frame = {
            "type": "call",
            "protocol": PROTOCOL_VERSION,
            "tool": tool_name,
            "args": args,
            "kwargs": kwargs,
        }
        write_host_line(_json_line(host_frame, max_bytes=MAX_TOOL_VALUE_BYTES))

    def handle_call(msg: dict[str, Any]) -> None:
        nonlocal inflight
        try:
            send_call(msg)
        except CodecError as exc:
            send_exec_msg(
                {
                    "kind": KIND_RESULT,
                    "protocol": INTERNAL_PROTOCOL_VERSION,
                    "error": str(exc),
                    "error_kind": "codec",
                }
            )
            return
        inflight = True

    try:
        while True:
            kind, payload = events.get()
            if kind == "host_eof":
                host_closed = True
                if inflight:
                    inflight = False
                    send_exec_msg({"kind": KIND_EOF, "protocol": INTERNAL_PROTOCOL_VERSION})
                continue
            if kind == "host":
                if inflight:
                    inflight = False
                    forward_host_result(payload)
                continue
            if kind == "exec_eof":
                executor_without_final()
                return False
            msg = _parse_internal_frame(payload)
            if msg is None:
                continue
            msg_kind = msg["kind"]
            if msg_kind == KIND_OUT:
                data = msg.get("data")
                if isinstance(data, str):
                    forward_out(data)
                continue
            if msg_kind == KIND_CALL:
                if inflight:
                    continue
                if host_closed:
                    # Old child wrote the call and then read EOF from stdin.
                    with contextlib.suppress(CodecError):
                        send_call(msg)
                    send_exec_msg({"kind": KIND_EOF, "protocol": INTERNAL_PROTOCOL_VERSION})
                    continue
                handle_call(msg)
                continue
            # KIND_FINAL
            rc = msg.get("rc", 1)
            if not isinstance(rc, int):
                rc = 1
            stderr = msg.get("stderr", "")
            if not isinstance(stderr, str):
                stderr = str(stderr)
            send_host_msg(
                {
                    "type": "done",
                    "protocol": PROTOCOL_VERSION,
                    "stdout": "",
                    "stderr": _tail_utf8(stderr, max_output_bytes),
                    "rc": rc,
                }
            )
            return True
    except _ExecutorWriteFailed as exc:
        cause = exc.cause
        send_failure(f"Could not write to the executor ({type(cause).__name__}: {cause}). \n", 1)
        return False


def main() -> None:
    """Supervisor entry point."""
    _set_non_dumpable()
    proto_in, proto_out = _reserve_protocol_channel()
    host_write_lock = threading.Lock()

    def write_host_line(text: str) -> None:
        try:
            with host_write_lock:
                proto_out.write(text + "\n")
                proto_out.flush()
        except (OSError, ValueError) as exc:
            raise _HostGone from exc

    init_line = proto_in.readline()
    if not init_line:
        sys.exit(1)
    init = loads(init_line)
    version = init.get("protocol")
    if version != PROTOCOL_VERSION:
        write_host_line(
            _json_line(
                {
                    "type": "done",
                    "protocol": PROTOCOL_VERSION,
                    "stdout": "",
                    "stderr": (
                        f"Unsupported protocol version {version!r}; "
                        f"codecell requires {PROTOCOL_VERSION}\n"
                    ),
                    "rc": 1,
                }
            )
        )
        return

    raw_tools = init["tools"]
    code: str = init["code"]

    from ._runtime import MAX_OUTPUT_BYTES

    proc: subprocess.Popen[str] | None = None
    stderr_thread: threading.Thread | None = None
    graceful = False
    try:
        try:
            proc = subprocess.Popen(
                _executor_command(),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                close_fds=True,
            )
        except OSError as exc:
            write_host_line(
                _json_line(
                    {
                        "type": "done",
                        "protocol": PROTOCOL_VERSION,
                        "stdout": "",
                        "stderr": f"Could not start executor: {type(exc).__name__}: {exc}\n",
                        "rc": 1,
                    }
                )
            )
            return
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        stderr_thread = threading.Thread(
            target=_forward_stderr,
            args=(proc.stderr.fileno(),),
            name="codecell-executor-stderr",
            daemon=True,
        )
        stderr_thread.start()
        try:
            init_internal = dumps(
                {
                    "kind": KIND_INIT,
                    "protocol": INTERNAL_PROTOCOL_VERSION,
                    "tools": raw_tools,
                    "code": code,
                }
            )
            proc.stdin.write(init_internal + "\n")
            proc.stdin.flush()
        except (OSError, ValueError):
            pass
        try:
            graceful = _supervise(proc, proto_in, write_host_line, MAX_OUTPUT_BYTES)
        except _HostGone:
            graceful = False
    finally:
        if proc is not None:
            _stop_executor(proc, linger=graceful)
        if stderr_thread is not None:
            stderr_thread.join(timeout=_EXIT_WAIT_SECONDS)
