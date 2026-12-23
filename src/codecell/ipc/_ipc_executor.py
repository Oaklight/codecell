"""Executor process: runs user code with no host protocol descriptor.

The supervisor (``codecell.ipc._ipc_bootstrap``) starts this module in a child
process with stdin/stdout/stderr pipes between the two.  Those pipes carry
only the internal data protocol (``kind`` frames: ``init`` and ``result``
from the supervisor, ``out``/``call``/``final`` from the executor).  The
supervisor rewrites them into host frames; the executor can never write a
host ``done``, ``out``, or ``call`` frame, nor a host ``result``.

On start the data pipes are relocated above fd 256 and fds 0/1 are pointed
at ``os.devnull``, then the process is marked non-dumpable on Linux before
any user code runs.  If the supervisor's ``init`` frame carries a ``stdin``
payload (#9), it is decoded and installed as fd 0 through a temporary file
before user code runs; fd 0 never carries protocol frames.  User code still
shares this interpreter with the executor's data writer, so it can corrupt
its own channel (self-DoS) or write data frames; the supervisor validates
them and builds the host result.
"""

from __future__ import annotations

import base64
import binascii
import builtins
import contextlib
import os
import sys
import tempfile
import threading
import traceback
from collections.abc import Callable
from typing import Any

from .._errors import ToolError
from ._ipc_bootstrap import (
    _MAX_INIT_LINE_CHARS,
    INTERNAL_PROTOCOL_VERSION,
    KIND_CALL,
    KIND_EOF,
    KIND_FINAL,
    KIND_INIT,
    KIND_RESULT,
    _exit_code,
    _read_bounded_line,
    _reserve_protocol_channel,
    _set_non_dumpable,
    _StreamingStdout,
    _tail_utf8,
)
from ._wire import (
    MAX_TOOL_VALUE_BYTES,
    PROTOCOL_VERSION,
    CodecError,
    dumps,
    loads,
)


def _install_stdin(stdin_b64: str) -> str | None:
    """Point fd 0 at a temporary file holding the decoded stdin payload.

    Returns an error message when the payload cannot be installed, else
    ``None``.  The temporary file is closed right after ``dup2``; fd 0
    keeps the open file description, so user code reads the exact bytes
    and then EOF.  No protocol descriptor is involved, and the file is
    bounded by the parent's ``MAX_INPUT_BYTES``.
    """
    try:
        data = base64.b64decode(stdin_b64, validate=True)
    except (ValueError, binascii.Error) as exc:
        return f"Invalid stdin payload: {exc}\n"
    try:
        with tempfile.TemporaryFile() as tmp:
            tmp.write(data)
            tmp.flush()
            tmp.seek(0)
            os.dup2(tmp.fileno(), 0)
    except OSError as exc:
        return f"Could not install stdin: {type(exc).__name__}: {exc}\n"
    if os.name == "nt":
        try:
            import msvcrt

            binary_flag = getattr(os, "O_BINARY", 0)
            if binary_flag:
                msvcrt.setmode(0, binary_flag)
        except (ImportError, AttributeError, OSError):
            pass
    return None


def main(restore_path: list[str] | None = None) -> None:
    """Executor entry point.

    Args:
        restore_path: The ``sys.path`` the interpreter started with.  The
            launcher filters cwd entries out of ``sys.path`` while the runtime
            modules import; the original is put back right before user code
            runs, so user code sees the normal ``python -c`` path.
    """
    _set_non_dumpable()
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
        resp = loads(line)
        if isinstance(resp, dict) and resp.get("kind") == KIND_EOF:
            raise EOFError("Main process closed pipe")
        return resp

    init_line = _read_bounded_line(proto_in, _MAX_INIT_LINE_CHARS)
    if init_line is None:
        send_to_main(
            {
                "kind": KIND_FINAL,
                "protocol": INTERNAL_PROTOCOL_VERSION,
                "rc": 1,
                "stderr": f"init frame exceeds the limit of {_MAX_INIT_LINE_CHARS} characters\n",
            }
        )
        return
    if not init_line:
        sys.exit(1)
    init = loads(init_line)
    if (
        not isinstance(init, dict)
        or init.get("kind") != KIND_INIT
        or init.get("protocol") != INTERNAL_PROTOCOL_VERSION
    ):
        version = init.get("protocol") if isinstance(init, dict) else None
        send_to_main(
            {
                "kind": KIND_FINAL,
                "protocol": INTERNAL_PROTOCOL_VERSION,
                "rc": 1,
                "stderr": (
                    f"Unsupported internal protocol version {version!r}; "
                    f"codecell requires {INTERNAL_PROTOCOL_VERSION}\n"
                ),
            }
        )
        return

    raw_tools = init["tools"]
    if isinstance(raw_tools, dict):
        tool_docs: dict[str, str | None] = raw_tools
    else:
        tool_docs = {name: None for name in raw_tools}
    code: str = init["code"]

    raw_stdin = init.get("stdin")
    if isinstance(raw_stdin, str):
        stdin_error = _install_stdin(raw_stdin)
        if stdin_error is not None:
            send_to_main(
                {
                    "kind": KIND_FINAL,
                    "protocol": INTERNAL_PROTOCOL_VERSION,
                    "rc": 1,
                    "stderr": stdin_error,
                }
            )
            return

    from ..runtime._runtime import MAX_OUTPUT_BYTES

    captured_stdout = _StreamingStdout(send_to_main, MAX_OUTPUT_BYTES)
    sys.stdout = captured_stdout

    # One lock covers the send/recv pair so calls from user threads are
    # serialized instead of interleaving frames.
    call_lock = threading.Lock()
    namespace: dict = {}

    def make_stub_fn(tool_name: str, tool_doc: str | None) -> Callable[..., Any]:
        def stub(*args, **kwargs):
            with call_lock:
                captured_stdout.flush()  # keep output ordered before the call
                try:
                    send_to_main(
                        {
                            "kind": KIND_CALL,
                            "protocol": INTERNAL_PROTOCOL_VERSION,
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
            if (
                not isinstance(resp, dict)
                or resp.get("kind") != KIND_RESULT
                or resp.get("protocol") != PROTOCOL_VERSION
            ):
                got = resp.get("protocol") if isinstance(resp, dict) else None
                raise RuntimeError(
                    f"Protocol mismatch: main sent {got!r}, expected {PROTOCOL_VERSION}"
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

    for name, doc in tool_docs.items():
        namespace[name] = make_stub_fn(name, doc)

    # Execute the code.  Catch BaseException so SystemExit and
    # KeyboardInterrupt still produce a terminal status frame.
    exec_globals: dict = {"__builtins__": builtins.__dict__, "__name__": "__main__"}
    exec_globals.update(namespace)

    # The tool namespace wins over this convenience name.
    exec_globals.setdefault("ToolError", ToolError)

    rc = 0
    stderr_text = ""
    try:
        # Everything main() needs is imported by now; only user code runs
        # with the interpreter's original path (cwd entries included).
        if restore_path is not None:
            sys.path[:] = restore_path
        exec(compile(code, "<code_execution>", "exec"), exec_globals)
    except BaseException as exc:  # noqa: BLE001 - terminal status is mandatory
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
        # terminal status frame.
        with contextlib.suppress(BaseException):
            captured_stdout.flush()
        # Keep the end of stderr (the traceback), within the parent's cap.
        stderr_text = _tail_utf8(stderr_text, MAX_OUTPUT_BYTES)
        send_to_main(
            {
                "kind": KIND_FINAL,
                "protocol": INTERNAL_PROTOCOL_VERSION,
                "rc": rc,
                "stderr": stderr_text,
            }
        )


if __name__ == "__main__":
    main()
