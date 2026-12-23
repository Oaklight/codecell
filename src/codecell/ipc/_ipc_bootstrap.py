"""Supervisor process and shared IPC bootstrap helpers.

:class:`IpcSubprocessRuntime` starts this module with ``python -c`` as the
trusted **supervisor**.  The supervisor owns the host protocol channel (fds
0/1 on start), speaks protocol v1 to the parent, and runs no user code.

The supervisor starts a separate **executor** process
(``codecell.ipc._ipc_executor``) for the user's code and relays between the two.
The executor inherits only pipes to the supervisor (stdin/stdout/stderr of
the Popen; ``close_fds=True``), never the host protocol descriptors.  After
executor start those data pipes are relocated above 256 and fds 0/1 are
pointed at ``os.devnull`` before user code runs.

When the caller requests dependency environments, the parent starts the
supervisor with an optional ``--executor <path>`` argument naming the leased
disposable venv interpreter.  The supervisor keeps running on the parent's
own interpreter (it imports codecell and owns the host protocol), while the
executor is started with that interpreter.  The launcher loads the parent's
``codecell`` package through an explicit ``importlib.util.spec_from_file_location``
package spec instead of inserting the parent's package directory at
``sys.path[0]``: stdlib modules and the venv's site-packages keep their normal
precedence during bootstrap, while codecell modules still come from the parent
tree.  The interpreter path travels only as the supervisor's own command-line
argument, never in the executor's environment.

Internal channel
----------------

Executor -> supervisor frames carry data only (``kind`` is distinct from the
host frame ``type``):

    {"kind": "out",   "protocol": 1, "data": "3\\n"}
    {"kind": "call",  "protocol": 1, "tool": "add", "args": [1], "kwargs": {}}
    {"kind": "final", "protocol": 1, "rc": 0, "stderr": ""}

Supervisor -> executor frames:

    {"kind": "init",   "protocol": 1, "tools": {"add": "doc"}, "code": "..."}
    {"kind": "init",   "protocol": 1, "tools": ..., "code": ...,
     "stdin": "<base64 bytes>"}                     # optional user stdin
    {"kind": "result", "protocol": 1, "value": 3}  # host ``result`` fields
    {"kind": "eof",    "protocol": 1}

Execution context (#9).  The host ``init`` frame may carry ``env`` (a
``str``-to-``str`` mapping), ``cwd`` (absolute directory), and ``stdin``
(base64 of the user's stdin bytes).  The supervisor starts the executor
with that ``env`` and ``cwd``; the executor installs the decoded stdin by
pointing its own fd 0 at a temporary file (closed after ``dup2``) before
user code runs, so user stdin never travels on a protocol descriptor and
needs no extra inherited handle on Windows.  The supervisor itself keeps
the platform allow-list environment and the caller's cwd.  The executor
bootstrap removes cwd entries from ``sys.path`` while runtime modules
import (a workspace may contain a shadowing ``codecell`` or stdlib module),
then restores the original path before user code runs.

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
encoded by :mod:`codecell.ipc._wire`; an unencodable argument or result raises
``CodecError`` rather than being reported as a tool failure.  A child-side
call lock serializes calls from user threads.

Process boundary
----------------

The host protocol fds live only in the supervisor, which is marked
non-dumpable on Linux (``prctl(PR_SET_DUMPABLE, 0)``) so the executor cannot
open them through ``/proc/<supervisor>/fd``.  The executor is also marked
non-dumpable so its own descendants cannot open the executor's data fds.
While ``IpcSubprocessRuntime.execute()`` runs on Linux the calling parent is
marked non-dumpable too (process-wide refcount, prior value restored in
``finally``), so the executor cannot reopen the parent's pipe ends through
``/proc/<parent>/fd``; this also disables core dumps and ptrace/debugger
attach to the host process for the duration of the call.  An executor with
the same uid can still signal the supervisor (or the parent) and kill it;
the host then observes a failure, never a forged success.  It can also
inspect its own ``/proc/self`` state, like any same-uid process.  This is a
process separation, not a sandbox: resource limits, filesystem, network,
and environment remain the caller's.

The supervisor emits a host ``done`` for every path: the executor's final
status, or an executor that exits without one (``os._exit``, a fatal signal,
missing output descriptor), using the same failure wording as before.  A
timeout or host cancellation kills the whole process group on POSIX
(supervisor, executor, and in-group descendants).  On Windows the host can
signal only the direct child (the supervisor); the supervisor creates a Job
Object with ``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`` and assigns itself (or,
if that call fails, the executor) so terminating the supervisor kills the
executor and its descendants.  If the Job Object API fails the supervisor
warns and falls back to terminating the executor directly on normal exit;
an externally killed supervisor then leaves the executor running.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import queue
import select
import signal
import subprocess
import sys
import threading
import time
import warnings
from collections.abc import Callable, Mapping, Sequence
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
_STDERR_POLL_SECONDS = 0.05
_STDERR_SHUTDOWN_DRAIN_SECONDS = 0.2
_STDERR_JOIN_SECONDS = 0.5
_STDERR_WINDOWS_JOIN_SECONDS = 0.25

#: Supervisor event queue bound, matching the parent's 256-frame bound.
_QUEUE_HIGH_WATER = 256
#: Longest host frame line the supervisor buffers (a host ``result`` frame is
#: capped at ``MAX_TOOL_VALUE_BYTES`` by the parent, with framing overhead).
_MAX_HOST_LINE_CHARS = MAX_TOOL_VALUE_BYTES + 65_536
#: Longest internal executor frame line the supervisor buffers (a ``call``
#: frame is capped at ``MAX_TOOL_VALUE_BYTES``, a ``final`` stderr tail or an
#: ``out`` chunk can grow under JSON escaping).
_MAX_INTERNAL_LINE_CHARS = 2 * MAX_TOOL_VALUE_BYTES
#: Characters of an ``init`` frame line that carry the code, the tool
#: docstrings, and the environment (everything except ``stdin``).
_INIT_OVERHEAD_CHARS = 16 * 1024 * 1024
#: Longest ``init`` frame line (host -> supervisor, supervisor -> executor)
#: that is buffered: the base64 expansion of ``MAX_INPUT_BYTES`` of user
#: stdin plus :data:`_INIT_OVERHEAD_CHARS`.  A longer line is refused with an
#: error instead of being read into memory.
_MAX_INIT_LINE_CHARS = ((MAX_TOOL_VALUE_BYTES + 2) // 3) * 4 + _INIT_OVERHEAD_CHARS

_PR_GET_DUMPABLE = 3
_PR_SET_DUMPABLE = 4
_SYS_PRCTL_BY_MACHINE = {
    "x86_64": 157,
    "aarch64": 167,
    "armv7l": 172,
    "i386": 172,
    "i686": 172,
    "ppc": 171,
    "ppc64": 171,
    "ppc64le": 171,
    "riscv64": 258,
    "s390x": 172,
    "loongarch64": 218,
}
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9
_PROCESS_SET_QUOTA = 0x0100
_PROCESS_TERMINATE = 0x0001


def _validate_env(env: Mapping[Any, Any]) -> dict[str, str]:
    """Return a checked copy of a child environment mapping.

    Names must be non-empty ``str`` without ``=`` or NUL; values must be
    ``str`` without NUL.  Anything else would be rejected (or silently
    mangled) by the OS only after the process is half started.

    Raises:
        TypeError: If *env* is not a mapping or a name or value is not ``str``.
        ValueError: If a name or value has an empty name, ``=``, or NUL.
    """
    if not isinstance(env, Mapping):
        raise TypeError("env must be a mapping of str to str")
    resolved: dict[str, str] = {}
    for key, value in env.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise TypeError("env keys and values must be str")
        if not key:
            raise ValueError("env names must not be empty")
        if "=" in key or "\0" in key:
            raise ValueError(f"env name {key!r} must not contain '=' or NUL")
        if "\0" in value:
            raise ValueError(f"env value for {key!r} must not contain NUL")
        resolved[key] = value
    return resolved


def _block_sigpipe_in_thread() -> None:
    """Block ``SIGPIPE`` in the calling thread (POSIX).

    A host that reset ``SIGPIPE`` to ``SIG_DFL`` would otherwise die when a
    helper thread writes to a pipe whose reader has exited.  With the signal
    blocked the write fails with ``EPIPE`` instead; the pending signal is
    discarded when the thread ends.
    """
    if hasattr(signal, "pthread_sigmask") and hasattr(signal, "SIGPIPE"):
        with contextlib.suppress(OSError, ValueError):
            signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGPIPE})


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


def _prctl(option: int, arg2: int) -> int | None:
    """Call ``prctl(option, arg2, 0, 0, 0)`` through libc or the syscall.

    Returns:
        The raw return value (``-1`` on a failed call), or ``None`` when no
        call is available on this platform/architecture.
    """
    try:
        import ctypes
    except ImportError:
        return None
    try:
        libc = ctypes.CDLL(None, use_errno=True)
    except OSError:
        libc = None
    if libc is not None:
        func = getattr(libc, "prctl", None)
        if func is not None:
            try:
                func.restype = ctypes.c_int
                func.argtypes = [
                    ctypes.c_int,
                    ctypes.c_ulong,
                    ctypes.c_ulong,
                    ctypes.c_ulong,
                    ctypes.c_ulong,
                ]
                result = int(func(option, arg2, 0, 0, 0))
                if result != -1:
                    return result
            except (AttributeError, OSError, TypeError, ValueError):
                pass
    try:
        number = _SYS_PRCTL_BY_MACHINE.get(os.uname().machine)
    except (AttributeError, OSError):
        number = None
    if number is None:
        return None
    try:
        if libc is None:
            import ctypes

            libc = ctypes.CDLL(None, use_errno=True)
        syscall = getattr(libc, "syscall", None)
        if syscall is None:
            return None
        syscall.restype = ctypes.c_long
        return int(syscall(number, option, arg2, 0, 0, 0))
    except (AttributeError, ImportError, OSError, OverflowError, TypeError, ValueError):
        return None


def _get_dumpable() -> int | None:
    """Return this process's Linux dumpable flag (0, 1, or 2), or ``None``."""
    if not sys.platform.startswith("linux"):
        return None
    value = _prctl(_PR_GET_DUMPABLE, 0)
    if value is None or value < 0:
        return None
    return value


def _set_dumpable(value: int) -> bool:
    """Set this process's Linux dumpable flag; return whether it succeeded."""
    if not sys.platform.startswith("linux"):
        return False
    return _prctl(_PR_SET_DUMPABLE, value) == 0


def _set_non_dumpable() -> bool:
    """Mark this process non-dumpable on Linux.

    Returns:
        ``True`` when the process is now non-dumpable (``prctl`` succeeded);
        ``False`` on non-Linux or when the call failed.  On Linux a failure
        emits a :class:`RuntimeWarning` and leaves the process dumpable.
    """
    if not sys.platform.startswith("linux"):
        return False
    if _set_dumpable(0):
        return True
    warnings.warn(
        "codecell: prctl(PR_SET_DUMPABLE, 0) failed; process remains dumpable",
        RuntimeWarning,
        stacklevel=2,
    )
    return False


def _windows_kill_on_close_job() -> Any | None:
    """Create a Windows Job Object that kills its processes when closed.

    Returns:
        An opaque ``(kernel32, handle)`` pair on success, or ``None`` off
        Windows or when a Win32 call fails.
    """
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes
    except (ImportError, OSError):
        return None
    win_dll = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        return None

    class _BasicLimitInformation(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _IoCounters(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _ExtendedLimitInformation(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _BasicLimitInformation),
            ("IoInfo", _IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    try:
        kernel32 = win_dll("kernel32", use_last_error=True)
        kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        kernel32.SetInformationJobObject.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            wintypes.LPVOID,
            wintypes.DWORD,
        ]
        kernel32.SetInformationJobObject.restype = wintypes.BOOL
        kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.GetCurrentProcess.argtypes = []
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        handle = kernel32.CreateJobObjectW(None, None)
        if not handle:
            return None
        info = _ExtendedLimitInformation()
        info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = kernel32.SetInformationJobObject(
            handle,
            _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            kernel32.CloseHandle(handle)
            return None
    except (AttributeError, OSError, TypeError, ValueError):
        return None
    return (kernel32, handle)


def _assign_current_process_to_job(job: Any) -> bool:
    """Try to put the current process (and future children) in *job*."""
    kernel32, handle = job
    try:
        return bool(kernel32.AssignProcessToJobObject(handle, kernel32.GetCurrentProcess()))
    except (AttributeError, OSError, TypeError, ValueError):
        return False


def _assign_pid_to_job(job: Any, pid: int) -> bool:
    """Try to put process *pid* into *job*."""
    kernel32, handle = job
    try:
        process = kernel32.OpenProcess(_PROCESS_SET_QUOTA | _PROCESS_TERMINATE, False, pid)
        if not process:
            return False
        try:
            return bool(kernel32.AssignProcessToJobObject(handle, process))
        finally:
            kernel32.CloseHandle(process)
    except (AttributeError, OSError, TypeError, ValueError):
        return False


def _close_windows_job(job: Any) -> None:
    """Close a Job Object handle (kills its remaining processes on Windows)."""
    kernel32, handle = job
    with contextlib.suppress(AttributeError, OSError, TypeError, ValueError):
        kernel32.CloseHandle(handle)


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
    U+FFFD (see :func:`codecell.ipc._wire.clip_utf8`).  Writing a non-``str``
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


def _launcher_command(
    module: str,
    *,
    forward_path: bool,
    executable: str | None = None,
    args: Sequence[str] = (),
) -> list[str]:
    """Build the ``python -c`` command that starts ``codecell.<module>.main``.

    The process may start in a directory that holds modules shadowing the
    standard library or ``codecell`` (a caller workspace).  The launcher
    therefore removes cwd entries (``''``, ``'.'``, the absolute cwd) from
    ``sys.path``, preimports the standard-library modules ``main`` needs
    (``ctypes``, ``resource``, ``msvcrt``, ``importlib.util``), and then loads
    the ``codecell`` package from the caller's own package tree with an
    explicit ``spec_from_file_location`` spec.  The package directory is
    never inserted on ``sys.path``, so a host site-packages sibling cannot shadow
    stdlib or the dependency venv's site-packages during bootstrap.  The
    original path is passed to ``main`` when *forward_path* is set so the
    executor can restore it right before user code runs; nothing is added to
    it, so the package root is importable by user code only if it was on the
    path already.  The supervisor runs no user code and keeps the filtered
    path.

    *executable* selects the interpreter to run (default: ``sys.executable``);
    dependency environments pass the leased venv interpreter for the
    executor.  Extra command-line *args* are appended after the ``-c`` script
    and arrive in ``sys.argv[1:]``.
    """
    # This file is ``<package>/ipc/_ipc_bootstrap.py``; its package directory
    # is two levels up.  Deriving it from ``__file__`` keeps the launcher
    # working for a source tree (``src/codecell``), an editable install, and
    # a regular wheel install without assuming a repository layout.
    package_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    # tokenize/linecache: the executor formats tracebacks after the path is restored.
    preimports = ["ctypes", "importlib.util", "tokenize", "linecache"]
    preimports += ["ctypes.wintypes", "msvcrt"] if os.name == "nt" else ["resource"]
    lines = [
        "import os, sys",
        "_path = list(sys.path)",
        "_cwd = os.path.normcase(os.path.abspath(os.getcwd()))",
        "sys.path[:] = [p for p in _path if p not in ('', '.') and "
        "os.path.normcase(os.path.abspath(p)) != _cwd]",
        f"for _name in {tuple(preimports)!r}:",
        "    try:",
        "        __import__(_name)",
        "    except Exception:",
        "        pass",
        "import importlib.util",
        f"_pkg_dir = {package_dir!r}",
        "_spec = importlib.util.spec_from_file_location(",
        "    'codecell', os.path.join(_pkg_dir, '__init__.py'),",
        "    submodule_search_locations=[_pkg_dir],",
        ")",
        "if _spec is None or _spec.loader is None:",
        "    raise ImportError('cannot load codecell from ' + _pkg_dir)",
        "_pkg = importlib.util.module_from_spec(_spec)",
        "sys.modules['codecell'] = _pkg",
        "_spec.loader.exec_module(_pkg)",
        f"from codecell.{module} import main",
        "import codecell.runtime._runtime",
        "main(_path)" if forward_path else "main()",
    ]
    return [executable or sys.executable, "-c", "\n".join(lines), *args]


def _executor_command(executable: str | None = None) -> list[str]:
    """Run the executor bootstrap from the supervisor's own package tree.

    *executable* overrides the interpreter (used for a leased dependency
    environment); the launcher still loads codecell from the supervisor's own
    package tree through the controlled package spec, without putting the
    package directory on ``sys.path``.
    """
    return _launcher_command("ipc._ipc_executor", forward_path=True, executable=executable)


def _executor_from_argv(argv: Sequence[str]) -> str | None:
    """Parse the optional ``--executor <path>`` bootstrap argument."""
    if not argv:
        return None
    if len(argv) == 2 and argv[0] == "--executor" and argv[1]:
        return argv[1]
    raise ValueError(f"unexpected bootstrap arguments: {list(argv)!r}")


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


def _write_stderr(chunk: bytes) -> bool:
    """Write all of *chunk* to fd 2; return whether it succeeded."""
    view = memoryview(chunk)
    while view:
        try:
            written = os.write(2, view)
        except (OSError, ValueError):
            return False
        if written <= 0:
            return False
        view = view[written:]
    return True


def _forward_stderr_blocking(fd: int) -> None:
    """Copy the executor's OS stderr pipe until EOF (no stop support)."""
    try:
        while True:
            chunk = os.read(fd, _STDERR_CHUNK)
            if not chunk:
                return
            if not _write_stderr(chunk):
                return
    except (OSError, ValueError):
        return


def _forward_stderr(fd: int, stop: threading.Event) -> None:
    """Copy the executor's OS stderr pipe to the supervisor's stderr.

    On POSIX the read is interruptible through *stop*: after the executor has
    exited the thread drains what is already readable for a bounded time and
    returns instead of waiting for EOF from a descendant that inherited the
    write end.  On Windows pipes cannot be selected; the blocking copy runs
    and the supervisor joins it with a short timeout.
    """
    if os.name != "posix":
        _forward_stderr_blocking(fd)
        return
    try:
        while not stop.is_set():
            ready, _, _ = select.select([fd], [], [], _STDERR_POLL_SECONDS)
            if not ready:
                continue
            chunk = os.read(fd, _STDERR_CHUNK)
            if not chunk:
                return
            if not _write_stderr(chunk):
                return
        deadline = time.monotonic() + _STDERR_SHUTDOWN_DRAIN_SECONDS
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            ready, _, _ = select.select([fd], [], [], 0)
            if not ready:
                return
            chunk = os.read(fd, _STDERR_CHUNK)
            if not chunk:
                return
            if not _write_stderr(chunk):
                return
    except (OSError, ValueError):
        return


def _read_bounded_line(stream: Any, limit: int) -> str | None:
    """Read one line of at most *limit* characters.

    Returns:
        The line (``""`` at EOF), or ``None`` when the line exceeded *limit*
        and its remainder was discarded through the newline.
    """
    chunk = stream.readline(limit + 1)
    if not chunk:
        return ""
    if chunk.endswith("\n"):
        return chunk if len(chunk) <= limit else None
    if len(chunk) <= limit:
        return chunk  # EOF without a trailing newline
    while True:
        more = stream.readline(limit + 1)
        if not more or more.endswith("\n"):
            return None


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

    def wait_for_queue() -> None:
        while events.qsize() > _QUEUE_HIGH_WATER:
            time.sleep(0.005)

    def read_host() -> None:
        try:
            while True:
                line = _read_bounded_line(proto_in, _MAX_HOST_LINE_CHARS)
                if line is None:
                    continue
                if not line:
                    break
                wait_for_queue()
                events.put(("host", line))
        except (OSError, ValueError):
            pass
        events.put(("host_eof", None))

    def read_exec() -> None:
        try:
            assert proc.stdout is not None
            while True:
                line = _read_bounded_line(proc.stdout, _MAX_INTERNAL_LINE_CHARS)
                if line is None:
                    continue
                if not line:
                    break
                wait_for_queue()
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


def main(executor: str | None = None) -> None:
    """Supervisor entry point.

    Args:
        executor: Optional interpreter path for the executor process (the
            leased dependency venv).  When ``None``, an optional
            ``--executor <path>`` command-line argument is read instead; the
            supervisor itself always runs on the parent's interpreter.
    """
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

    try:
        if executor is None:
            executor = _executor_from_argv(sys.argv[1:])
    except ValueError as exc:
        write_host_line(
            _json_line(
                {
                    "type": "done",
                    "protocol": PROTOCOL_VERSION,
                    "stdout": "",
                    "stderr": f"Invalid bootstrap arguments: {exc}\n",
                    "rc": 1,
                }
            )
        )
        return

    def fail_init(message: str) -> None:
        write_host_line(
            _json_line(
                {
                    "type": "done",
                    "protocol": PROTOCOL_VERSION,
                    "stdout": "",
                    "stderr": message,
                    "rc": 1,
                }
            )
        )

    init_line = _read_bounded_line(proto_in, _MAX_INIT_LINE_CHARS)
    if init_line is None:
        fail_init(f"init frame exceeds the limit of {_MAX_INIT_LINE_CHARS} characters\n")
        return
    if not init_line:
        sys.exit(1)
    init = loads(init_line)
    version = init.get("protocol")
    if version != PROTOCOL_VERSION:
        fail_init(
            f"Unsupported protocol version {version!r}; codecell requires {PROTOCOL_VERSION}\n"
        )
        return

    raw_tools = init["tools"]
    code: str = init["code"]
    exec_env: dict[str, str] | None = None
    if "env" in init:
        try:
            exec_env = _validate_env(init["env"])
        except (TypeError, ValueError) as exc:
            fail_init(f"Invalid env in init frame: {exc}\n")
            return
    raw_cwd = init.get("cwd")
    exec_cwd: str | None = raw_cwd if isinstance(raw_cwd, str) else None
    raw_stdin = init.get("stdin")
    stdin_b64: str | None = raw_stdin if isinstance(raw_stdin, str) else None

    from ..runtime._runtime import MAX_OUTPUT_BYTES

    job: Any | None = None
    job_covers_self = False
    stderr_stop = threading.Event()
    proc: subprocess.Popen[str] | None = None
    stderr_thread: threading.Thread | None = None
    graceful = False
    try:
        if os.name == "nt":
            job = _windows_kill_on_close_job()
            if job is None:
                warnings.warn(
                    "codecell: could not create a Windows Job Object; "
                    "termination of the supervisor may leave the executor running",
                    RuntimeWarning,
                    stacklevel=2,
                )
            else:
                job_covers_self = _assign_current_process_to_job(job)
        exec_popen_kwargs: dict[str, Any] = {}
        if exec_env is not None:
            exec_popen_kwargs["env"] = exec_env
        if exec_cwd is not None:
            exec_popen_kwargs["cwd"] = exec_cwd
        try:
            proc = subprocess.Popen(
                _executor_command(executor),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                close_fds=True,
                **exec_popen_kwargs,
            )
        except (OSError, ValueError) as exc:
            fail_init(f"Could not start executor: {type(exc).__name__}: {exc}\n")
            return
        if job is not None and not job_covers_self and not _assign_pid_to_job(job, proc.pid):
            warnings.warn(
                "codecell: could not assign the executor to the Windows Job Object; "
                "termination of the supervisor may leave the executor running",
                RuntimeWarning,
                stacklevel=2,
            )
            _close_windows_job(job)
            job = None
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        stderr_thread = threading.Thread(
            target=_forward_stderr,
            args=(proc.stderr.fileno(), stderr_stop),
            name="codecell-executor-stderr",
            daemon=True,
        )
        stderr_thread.start()
        try:
            init_internal_fields: dict[str, Any] = {
                "kind": KIND_INIT,
                "protocol": INTERNAL_PROTOCOL_VERSION,
                "tools": raw_tools,
                "code": code,
            }
            if stdin_b64 is not None:
                init_internal_fields["stdin"] = stdin_b64
            init_internal = dumps(init_internal_fields)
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
            stderr_stop.set()
            join_seconds = (
                _STDERR_JOIN_SECONDS if os.name == "posix" else _STDERR_WINDOWS_JOIN_SECONDS
            )
            stderr_thread.join(timeout=join_seconds)
        if job is not None and not job_covers_self:
            # The supervisor is not in the job; closing it kills the executor
            # and any descendants that outlived the direct termination above.
            _close_windows_job(job)
