"""Bootstrap script executed inside the IPC subprocess.

:class:`IpcSubprocessRuntime` starts this module with ``python -c``, after
putting the parent's own package root first on ``sys.path`` so the child
runs the same protocol and codec as the parent.  It receives tool specs and code over a
dedicated channel, builds stub functions that send IPC messages back to
the main process for real tool execution, then runs the code via
``exec()``.

Protocol (JSON messages):

    Main → Sub:  {"type": "init", "protocol": 1, "tools": {"add": "doc"}, "code": "..."}
    Sub → Main:  {"type": "call", "protocol": 1, "tool": "add", "args": [1], "kwargs": {}}
    Main → Sub:  {"type": "result", "protocol": 1, "value": 3}
    Sub → Main:  {"type": "out", "protocol": 1, "data": "3\\n"}
    Sub → Main:  {"type": "done", "protocol": 1, "stdout": "", "stderr": "", "rc": 0}

Captured stdout streams in bounded ``out`` frames (flushed per line, per
8 KiB, before every ``call`` and before ``done``); the child stops sending
once it has sent more than ``MAX_OUTPUT_BYTES``.  ``done.stdout`` is kept
for compatibility and is empty.  An error ``result`` may also carry
``error_type`` and ``error_message``; the stub then raises
:class:`codecell.ToolError`.  Frames without them still work.

Every frame carries ``protocol``; an unknown version is rejected with a
terminal ``done`` and an actionable message.  Tool calls are serialized
by a lock so calls from user threads cannot interleave frames.  Values
are encoded by :mod:`codecell._wire`; an unencodable argument or result
raises ``CodecError`` rather than being reported as a tool failure.

    On error:
    Main → Sub:  {"type": "result", "protocol": 1, "error": "ZeroDivisionError: ...",
                  "error_type": "ZeroDivisionError", "error_message": "..."}
    Sub → Main:  {"type": "done", "protocol": 1, "stdout": "", "stderr": "...", "rc": 1}

Channel reservation
-------------------

The protocol uses duplicated descriptors relocated to high fd numbers,
and file descriptors 0 and 1 are redirected to ``os.devnull`` before any
user code runs.  The obvious handles (``sys.stdin``, ``sys.__stdout__``,
``io.open(1)``) therefore cannot read or forge protocol frames, and
closing the low fds does not break the channel.

This is hardening, not a same-process security boundary: a determined
program can enumerate ``/proc/self/fd`` or walk frames to reach the
writer.  Full enforcement needs a protocol shim in a separate process or
the container backend.

A ``done`` frame is sent on every Python exit path, including
``SystemExit`` and ``KeyboardInterrupt``.  ``os._exit`` and fatal signals
still terminate the process without a frame; the caller reports that as a
failure with the exit status or signal.
"""

from __future__ import annotations

import contextlib
import io
import os
import sys
import threading
import traceback
from collections.abc import Callable
from typing import Any

from ._errors import ToolError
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

    Predictable low descriptors (3, 4, ...) are easy for user code to
    close or write to; a high descriptor makes accidental interference
    unlikely.  Frame introspection can still reach the writer, so this is
    hardening rather than a boundary.  The search is bounded by the
    process's ``RLIMIT_NOFILE``; if no candidate is available the original
    descriptor is kept so the channel still works.  The relocated
    descriptor is non-inheritable, so a spawned grandchild cannot write to
    the protocol channel through ``close_fds=False``.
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

    The duplicates share the original open file descriptions, so the
    init line and later frames flow unchanged.  After this returns, user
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
    """``sys.stdout`` replacement that streams ``out`` frames to the parent.

    Text is buffered and flushed on a newline, at ``_OUT_CHUNK_CHARS``,
    and on demand.  ``close()`` is a no-op: user code may close
    ``sys.stdout`` and the output so far must still reach the caller.
    The limit counts UTF-8 bytes.  After more than ``limit`` bytes were
    sent the rest is dropped; the parent only needs one byte past its cap
    to add the truncation marker.  A character cut by the limit is sent as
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
                        "type": "out",
                        "protocol": PROTOCOL_VERSION,
                        "data": data[start : start + _OUT_CHUNK_CHARS],
                    }
                )
            except (OSError, ValueError):
                self._dead = True
                return


def main() -> None:
    """Bootstrap entry point."""
    proto_in, proto_out = _reserve_protocol_channel()

    send_lock = threading.Lock()

    def send_to_main(msg: dict, *, max_bytes: int | None = None) -> None:
        line = dumps(msg, max_bytes=max_bytes) + "\n"
        with send_lock:
            proto_out.write(line)
            proto_out.flush()

    def recv_from_main() -> dict:
        line = proto_in.readline()
        if not line:
            raise EOFError("Main process closed pipe")
        return loads(line)

    init_line = proto_in.readline()
    if not init_line:
        sys.exit(1)
    init = loads(init_line)
    version = init.get("protocol")
    if version != PROTOCOL_VERSION:
        send_to_main(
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
        return

    # tools can be a list of names (legacy) or a dict of name→doc
    raw_tools = init["tools"]
    if isinstance(raw_tools, dict):
        tool_docs: dict[str, str | None] = raw_tools
    else:
        tool_docs = {name: None for name in raw_tools}
    code: str = init["code"]

    from ._runtime import MAX_OUTPUT_BYTES

    captured_stdout = _StreamingStdout(send_to_main, MAX_OUTPUT_BYTES)
    sys.stdout = captured_stdout

    # Build stub namespace.  One lock covers the send/recv pair so calls
    # from user threads are serialized instead of interleaving frames.
    call_lock = threading.Lock()
    namespace: dict = {}
    for name, doc in tool_docs.items():

        def make_stub_fn(tool_name: str, tool_doc: str | None) -> Callable[..., Any]:
            def stub(*args, **kwargs):
                with call_lock:
                    captured_stdout.flush()  # keep output ordered before the call
                    try:
                        send_to_main(
                            {
                                "type": "call",
                                "protocol": PROTOCOL_VERSION,
                                "tool": tool_name,
                                "args": list(args),
                                "kwargs": kwargs,
                            },
                            max_bytes=MAX_TOOL_VALUE_BYTES,
                        )
                    except CodecError as exc:
                        raise CodecError(
                            f"arguments for tool {tool_name!r} are not encodable: {exc}"
                        ) from exc
                    resp = recv_from_main()
                if resp.get("protocol") != PROTOCOL_VERSION:
                    raise RuntimeError(
                        f"Protocol mismatch: main sent {resp.get('protocol')!r}, "
                        f"expected {PROTOCOL_VERSION}"
                    )
                if resp.get("error"):
                    if resp.get("error_kind") == "codec":
                        raise CodecError(resp["error"])
                    error_type = resp.get("error_type")
                    if isinstance(error_type, str) and error_type:
                        detail = resp.get("error_message")
                        if not isinstance(detail, str):
                            detail = str(resp["error"])
                        raise ToolError(tool_name, detail, error_type)
                    raise ToolError(tool_name, str(resp["error"]))
                return resp["value"]

            stub.__name__ = tool_name
            stub.__qualname__ = tool_name
            stub.__doc__ = tool_doc
            return stub

        namespace[name] = make_stub_fn(name, doc)

    # Execute the code.  Catch BaseException so SystemExit and
    # KeyboardInterrupt still produce a terminal frame.
    import builtins

    exec_globals: dict = {"__builtins__": builtins.__dict__, "__name__": "__main__"}
    exec_globals.update(namespace)

    # The tool namespace wins over this convenience name.
    exec_globals.setdefault("ToolError", ToolError)

    rc = 0
    stderr_text = ""
    try:
        exec(compile(code, "<code_execution>", "exec"), exec_globals)
    except BaseException as exc:  # noqa: BLE001 - terminal frame is mandatory
        rc = _exit_code(exc)
        if isinstance(exc, SystemExit):
            # A clean exit is not an error; only a message is reported.
            if isinstance(exc.code, str):
                stderr_text = f"{exc.code}\n"
            elif exc.code is None or isinstance(exc.code, int):
                stderr_text = ""
            else:
                stderr_text = f"{exc.code!r}\n"
        else:
            stderr_text = traceback.format_exc()
    finally:
        # A failing flush (closed channel, hostile state) must not cost the
        # terminal frame.
        with contextlib.suppress(BaseException):
            captured_stdout.flush()
        # Keep the end of stderr (the traceback), within the parent's cap.
        stderr_text = _tail_utf8(stderr_text, MAX_OUTPUT_BYTES)
        send_to_main(
            {
                "type": "done",
                "protocol": PROTOCOL_VERSION,
                "stdout": "",
                "stderr": stderr_text,
                "rc": rc,
            }
        )


if __name__ == "__main__":
    main()
