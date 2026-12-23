"""Base runtime and validator abstractions.

Defines the ABC for code execution runtimes and validators.
Language-specific implementations (the Python validator) inherit from
these and provide their own validation logic and interpreter invocation.
"""

from __future__ import annotations

import base64
import contextlib
import contextvars
import errno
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
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterator, Mapping
from typing import Any

from .._types import CodeResult
from ..deps._deps_runtime import (
    lease_dependency_environment,
    parse_dependency_manifest,
)
from ..ipc._ipc_bootstrap import (
    _block_sigpipe_in_thread,
    _get_dumpable,
    _launcher_command,
    _set_dumpable,
    _validate_env,
)
from ..ipc._wire import (
    MAX_TOOL_VALUE_BYTES,
    PROTOCOL_VERSION,
    CodecError,
    clip_utf8,
    dumps,
    loads,
)
from ._admission import acquire_execution, acquire_provisioning

# Maximum bytes kept for stdout / stderr to prevent memory exhaustion.
MAX_OUTPUT_BYTES = 65_536  # 64 KB

#: Largest stdin payload accepted by ``execute()``, matching tool values.
MAX_INPUT_BYTES = MAX_TOOL_VALUE_BYTES

TRUNCATION_MARKER = "\n... [output truncated]"

#: Caller environment variables copied when ``env`` is ``None`` (POSIX).
_POSIX_ENV_ALLOWLIST = (
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "USER",
    "LOGNAME",
)
#: Caller environment variables copied when ``env`` is ``None`` (Windows,
#: matched case-insensitively).
_WINDOWS_ENV_ALLOWLIST = (
    "Path",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    "TEMP",
    "TMP",
    "SYSTEMDRIVE",
)


def _default_env(
    source: Mapping[str, str] | None = None, *, windows: bool | None = None
) -> dict[str, str]:
    """Copy the platform's safe allow-list from *source* (default ``os.environ``).

    Only keys present in *source* are included.  On Windows names match
    case-insensitively; the caller's spelling is kept.  No other variable
    (tokens, credentials, proxies) reaches the child.  *windows* selects the
    platform rules (default: the running platform); tests pass it to cover
    the Windows list on any host.
    """
    environ = os.environ if source is None else source
    if os.name == "nt" if windows is None else windows:
        wanted = {name.casefold() for name in _WINDOWS_ENV_ALLOWLIST}
        selected: dict[str, str] = {}
        seen: set[str] = set()
        for key, value in environ.items():
            folded = key.casefold()
            if folded in wanted and folded not in seen:
                selected[key] = value
                seen.add(folded)
        return selected
    return {key: environ[key] for key in _POSIX_ENV_ALLOWLIST if key in environ}


def _resolve_env(env: Mapping[str, str] | None) -> dict[str, str]:
    """Resolve the child environment: default allow-list or an explicit copy."""
    if env is None:
        return _default_env()
    return _validate_env(env)


def _physical_path(raw: str | os.PathLike[str], label: str) -> str:
    """Return the absolute, symlink-resolved form of a path argument.

    ``realpath`` resolves ``..`` after following symlinks, as the OS does
    when the child ``chdir``s; lexical normalisation would not.
    """
    try:
        text = os.fspath(raw)
    except TypeError:
        raise TypeError(f"{label} must be a path-like object or None") from None
    return os.path.realpath(os.fsdecode(text))


def _resolve_cwd(
    cwd: str | os.PathLike[str] | None,
    workspace: str | os.PathLike[str] | None,
) -> tuple[str | None, bool]:
    """Validate ``cwd``/``workspace``; return the child directory and whether to create it.

    A relative path is resolved against the caller's current directory at
    call time.  This function has no side effects: a ``workspace`` that
    does not exist yet is reported through the returned flag and created by
    :func:`_create_workspace` once every other argument has been checked.  A
    missing or non-directory path raises :class:`ValueError` before spawn.

    Returns:
        ``(path, create)``; ``path`` is ``None`` when neither option is set.
    """
    if cwd is not None and workspace is not None:
        raise ValueError("cwd and workspace cannot both be set")
    if workspace is not None:
        path = _physical_path(workspace, "workspace")
        if os.path.isdir(path):
            return path, False
        if os.path.lexists(path):
            raise ValueError(f"workspace {path!r} is not a directory")
        return path, True
    if cwd is not None:
        path = _physical_path(cwd, "cwd")
        if not os.path.isdir(path):
            raise ValueError(f"cwd {path!r} is not an existing directory")
        return path, False
    return None, False


def _create_workspace(path: str) -> None:
    """Create the workspace directory (with parents) validated by :func:`_resolve_cwd`."""
    try:
        os.makedirs(path, exist_ok=True)
    except OSError as exc:
        raise ValueError(f"workspace {path!r} could not be created: {exc}") from exc
    if not os.path.isdir(path):
        raise ValueError(f"workspace {path!r} is not a directory")


def _encode_stdin(stdin: str | bytes | bytearray | memoryview | None) -> bytes | None:
    """Encode user stdin to bytes (UTF-8 for ``str``), enforcing the cap.

    ``bytearray`` and ``memoryview`` are copied to ``bytes`` (after the size
    check), so a caller that mutates its buffer later cannot change what the
    child reads.
    """
    if stdin is None:
        return None
    if isinstance(stdin, str):
        data = stdin.encode("utf-8")
    elif isinstance(stdin, bytes):
        data = stdin
    elif isinstance(stdin, (bytearray, memoryview)):
        size = memoryview(stdin).nbytes
        if size > MAX_INPUT_BYTES:
            raise ValueError(f"stdin is {size} bytes, limit is {MAX_INPUT_BYTES} bytes")
        data = bytes(stdin)
    else:
        raise TypeError("stdin must be str, bytes, bytearray, memoryview, or None")
    if len(data) > MAX_INPUT_BYTES:
        raise ValueError(f"stdin is {len(data)} bytes, limit is {MAX_INPUT_BYTES} bytes")
    return data


def _prepare_context(
    env: Mapping[str, str] | None,
    cwd: str | os.PathLike[str] | None,
    workspace: str | os.PathLike[str] | None,
    stdin: str | bytes | bytearray | memoryview | None,
    *,
    create_workspace: bool = True,
) -> tuple[dict[str, str], str | None, bytes | None]:
    """Validate every execution-context option, then create the workspace.

    All checks run first and have no side effects, so a rejected call leaves
    nothing behind; the workspace directory is created last unless
    ``create_workspace=False`` (the runtime calls :func:`_create_workspace`
    after admission control accepts the call and, when dependencies are
    requested, after the provisioning permit is acquired).

    Returns:
        ``(child_env, child_cwd, stdin_bytes)``.
    """
    child_env = _resolve_env(env)
    child_cwd, create = _resolve_cwd(cwd, workspace)
    stdin_bytes = _encode_stdin(stdin)
    if create and create_workspace:
        assert child_cwd is not None
        _create_workspace(child_cwd)
    return child_env, child_cwd, stdin_bytes


def truncate(text: str, max_bytes: int = MAX_OUTPUT_BYTES) -> str:
    """Truncate *text* to at most *max_bytes* UTF-8 bytes.

    If truncation occurs, a marker is appended so the caller knows the
    output was clipped.

    Args:
        text: The string to truncate.
        max_bytes: Maximum number of UTF-8 bytes allowed.

    Returns:
        The (possibly truncated) string.
    """
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text
    truncated = encoded[:max_bytes].decode("utf-8", errors="ignore")
    return truncated + TRUNCATION_MARKER


#: Prefix for stderr whose drained head was dropped to keep the in-band tail.
HEAD_DROPPED_MARKER = "[earlier stderr truncated]\n"


def _byte_len(text: str) -> int:
    return len(text.encode("utf-8", errors="replace"))


def _merge_stderr(head: str, head_clipped: bool, tail: str) -> str:
    """Compose drained user stderr (*head*) with the in-band *tail*.

    The tail carries the traceback or ``SystemExit`` message, the part a
    reader needs most, so it is kept whole and the head gives way.  A
    newline separates them when the head does not end with one, so a line
    starting with ``Traceback`` stays recognisable.

    Args:
        head: Stderr drained from the pipe (at most ``MAX_OUTPUT_BYTES``).
        head_clipped: Whether bytes after *head* were dropped by the drain.
        tail: The ``stderr`` field of the terminal frame.

    Returns:
        The combined text.  As elsewhere, the cap applies to the retained
        payload; a marker is added outside it.
    """
    if not tail:
        return truncate(head + (TRUNCATION_MARKER if head_clipped else ""))
    sep = "" if not head or head.endswith("\n") else "\n"
    if not head_clipped and _byte_len(head) + len(sep) + _byte_len(tail) <= MAX_OUTPUT_BYTES:
        return head + sep + tail
    room = MAX_OUTPUT_BYTES - _byte_len(tail) - len(sep)
    if room <= 0:
        return HEAD_DROPPED_MARKER + tail
    kept = head.encode("utf-8", errors="replace")[:room].decode("utf-8", errors="ignore")
    return kept + TRUNCATION_MARKER + "\n" + tail


_IS_POSIX = os.name == "posix"
_GRACE_SECONDS = 1.0
_ATEXIT_SECONDS = 2.0
_REAP_SECONDS = 5.0
#: Time a pipe drain gets to reach EOF after the group is torn down.
_DRAIN_GRACE_SECONDS = 0.25
#: Bound on a stopped drain's poll loop (and on the final join).
_DRAIN_JOIN_SECONDS = 1.0
_DRAIN_POLL_MS = 50


def _spawn_kwargs() -> dict[str, Any]:
    """Return Popen kwargs that put the child in its own process group.

    On Windows there is no session/group creation flag here: the IPC
    supervisor owns a Job Object (``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE``)
    that kills the executor tree when the supervisor dies.  The direct child
    of the parent is still signalled on Windows.
    """
    return {"start_new_session": True} if _IS_POSIX else {}


_DUMPABLE_LOCK = threading.Lock()
_DUMPABLE_DEPTH = 0
_DUMPABLE_PRIOR: int | None = None


@contextlib.contextmanager
def _non_dumpable_parent() -> Iterator[None]:
    """Keep the calling process non-dumpable while an IPC execution runs.

    Linux only.  ``PR_SET_DUMPABLE=0`` stops the executor from reopening the
    parent's pipe ends through ``/proc/<parent>/fd``.  It also disables core
    dumps of the host process and ptrace/debugger attach while any call is
    running.  A process-wide refcount holds the state across concurrent or
    nested ``execute()`` calls and restores the prior value when the last one
    exits.
    """
    global _DUMPABLE_DEPTH, _DUMPABLE_PRIOR
    if not sys.platform.startswith("linux"):
        yield
        return
    acquired = False
    with _DUMPABLE_LOCK:
        if _DUMPABLE_DEPTH == 0:
            prior = _get_dumpable()
            if prior is None:
                warnings.warn(
                    "codecell: could not read PR_GET_DUMPABLE; parent remains dumpable",
                    RuntimeWarning,
                    stacklevel=2,
                )
            elif not _set_dumpable(0):
                warnings.warn(
                    "codecell: prctl(PR_SET_DUMPABLE, 0) failed; parent remains dumpable",
                    RuntimeWarning,
                    stacklevel=2,
                )
            else:
                _DUMPABLE_PRIOR = prior
                acquired = True
        else:
            acquired = True
        if acquired:
            _DUMPABLE_DEPTH += 1
    try:
        yield
    finally:
        if acquired:
            restore: int | None = None
            with _DUMPABLE_LOCK:
                _DUMPABLE_DEPTH -= 1
                if _DUMPABLE_DEPTH == 0:
                    restore = _DUMPABLE_PRIOR
                    _DUMPABLE_PRIOR = None
            if restore is not None and not _set_dumpable(restore):
                warnings.warn(
                    f"codecell: could not restore PR_SET_DUMPABLE to {restore}",
                    RuntimeWarning,
                    stacklevel=2,
                )


def _bootstrap_command(executor: str | None = None) -> list[str]:
    """Run the IPC bootstrap from the parent's own package tree.

    ``python -m codecell.ipc._ipc_bootstrap`` resolves ``codecell`` from the
    child's cwd and ``PYTHONPATH``, which can point at a different
    checkout than the one the parent imported.  Pinning the parent's
    package directory keeps both sides on the same protocol and codec, and the
    shared launcher keeps cwd entries off ``sys.path`` for the supervisor's
    whole life (it runs no user code).

    When *executor* is given it is passed to the supervisor as an optional
    command-line argument (``--executor <path>``) that selects the
    interpreter for the user-code executor process; the supervisor itself
    still runs on the parent's interpreter.
    """
    if executor is None:
        return _launcher_command("ipc._ipc_bootstrap", forward_path=False)
    return _launcher_command(
        "ipc._ipc_bootstrap", forward_path=False, args=("--executor", executor)
    )


def _pin_pidfd(pid: int) -> int | None:
    """Pin *pid* against reuse while the group is being torn down."""
    opener = getattr(os, "pidfd_open", None)
    if not _IS_POSIX or opener is None:
        return None
    try:
        return opener(pid)
    except OSError:
        return None


def _close_fd(fd: int | None) -> None:
    if fd is None:
        return
    with contextlib.suppress(OSError):
        os.close(fd)


def _group_alive(proc: subprocess.Popen[Any]) -> bool:
    """Return whether any process in the child's group still exists."""
    if not _IS_POSIX:
        return proc.poll() is None
    try:
        os.killpg(proc.pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _signal_group(proc: subprocess.Popen[Any], sig: int) -> None:
    """Signal the child's process group on POSIX, or the child on Windows.

    On Windows the IPC supervisor is the direct child; terminating it makes
    the OS close its Job Object and kill the executor tree when the Job
    Object API worked (``codecell.ipc._ipc_bootstrap``).
    """
    if _IS_POSIX:
        with contextlib.suppress(OSError):
            os.killpg(proc.pid, sig)
    else:
        with contextlib.suppress(OSError):
            proc.send_signal(sig)


def _terminate_group(proc: subprocess.Popen[Any], grace: float = _GRACE_SECONDS) -> None:
    """SIGTERM the child's group, wait, then SIGKILL survivors and reap.

    On Windows only the direct child is signalled; for
    :class:`IpcSubprocessRuntime` that is the supervisor, whose Windows Job
    Object also terminates the executor and its descendants when available.
    If Job Object creation failed (warned by the supervisor), executor
    grandchildren may survive.  The leader's pid is pinned by the caller with
    :func:`_pin_pidfd` so the group id cannot be recycled during teardown.

    Liveness is decided on the *group*, not the leader: both runtimes reap
    the leader before teardown on normal and crash exits, while detached
    descendants keep the group alive.  Teardown also completes even when a
    second ``KeyboardInterrupt`` arrives during the grace period — SIGKILL
    still goes out, and the interrupt is re-raised afterwards so it is not
    swallowed.
    """
    kill_signal = getattr(signal, "SIGKILL", signal.SIGTERM)
    interrupted: BaseException | None = None
    try:
        if proc.poll() is None or _group_alive(proc):
            _signal_group(proc, signal.SIGTERM)
        deadline = time.monotonic() + grace
        while time.monotonic() < deadline:
            if proc.poll() is not None and not _group_alive(proc):
                break
            time.sleep(0.02)
    except BaseException as exc:  # noqa: BLE001 - finish teardown, then re-raise
        interrupted = exc
    finally:
        with contextlib.suppress(BaseException):
            if proc.poll() is None or _group_alive(proc):
                _signal_group(proc, kill_signal)
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=_REAP_SECONDS)
    if interrupted is not None:
        raise interrupted


class _PipeDrain:
    """Continuously drain a child pipe into a bounded buffer.

    The pipe must be read even when the caller does not want the bytes:
    once the OS pipe buffer fills, the child blocks in ``write``.  Only
    the first :data:`MAX_OUTPUT_BYTES` are retained; the remainder is
    drained and discarded.

    ``stop()`` ends the reader on POSIX without waiting for EOF, so a
    process outside the killed group that still holds the write end cannot
    stall teardown.  Bytes already in the pipe are read before the reader
    exits.  On platforms without ``select.poll`` the read stays blocking
    and ``stop()`` takes effect after the next chunk or EOF.
    """

    def __init__(self, source: Any, name: str = "codecell-stderr-drain") -> None:
        self._fd: int | None = source if isinstance(source, int) else source.fileno()
        self._source = source
        self._buffer = bytearray()
        self._total = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name=name, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        """Ask the reader to finish once the pipe has no more ready bytes."""
        self._stop.set()

    def join(self, timeout: float) -> None:
        if self._thread.ident is not None:  # never started: nothing to join
            self._thread.join(timeout)

    def close(self) -> None:
        """Close the underlying pipe or stream after the reader has exited."""
        fd, self._fd = self._fd, None
        if fd is None:
            return
        if isinstance(self._source, int):
            with contextlib.suppress(OSError):
                os.close(fd)
        else:
            with contextlib.suppress(Exception):
                self._source.close()

    def snapshot(self) -> tuple[str, bool]:
        """Return the retained text and whether later bytes were dropped."""
        with self._lock:
            raw = bytes(self._buffer)
            total = self._total
        return raw.decode("utf-8", errors="replace"), total > len(raw)

    def text(self) -> str:
        """Return the retained text with the truncation marker when clipped."""
        text, clipped = self.snapshot()
        if _byte_len(text) > MAX_OUTPUT_BYTES:
            return truncate(text)
        return text + (TRUNCATION_MARKER if clipped else "")

    def _run(self) -> None:
        fd = self._fd
        if fd is None:
            return
        poller = None
        if _IS_POSIX and hasattr(select, "poll"):
            try:
                poller = select.poll()
                poller.register(fd, select.POLLIN)
            except (OSError, ValueError):
                poller = None
        after_stop = 0
        while True:
            stopping = self._stop.is_set()
            if poller is not None:
                try:
                    ready = poller.poll(0 if stopping else _DRAIN_POLL_MS)
                except OSError:
                    return
                if not ready:
                    if stopping:
                        return
                    continue
            elif stopping:
                # No poll on this platform: the read below is already
                # blocking, so the stop can only be honoured after it wakes.
                pass
            try:
                chunk = os.read(fd, 65_536)
            except OSError:
                return
            if not chunk:
                return
            with self._lock:
                self._total += len(chunk)
                room = MAX_OUTPUT_BYTES - len(self._buffer)
                if room > 0:
                    self._buffer.extend(chunk[:room])
            if stopping:
                after_stop += 1
                if after_stop >= 8:
                    return


def _disable_sigpipe_on_fd(fd: int) -> bool:
    """Ask macOS not to generate ``SIGPIPE`` for writes to *fd* (macOS only).

    Returns ``True`` when the descriptor flag was set.  Linux relies on the
    writer thread blocking ``SIGPIPE``; macOS can deliver it process-wide, so
    where available the descriptor-level flag is preferred because it leaves
    the host's disposition untouched.
    """
    if not sys.platform.startswith("darwin"):
        return False
    try:
        import fcntl
    except ImportError:
        return False
    flag = getattr(fcntl, "F_SETNOSIGPIPE", None)
    if flag is None:
        return False
    try:
        fcntl.fcntl(fd, flag, 1)
    except OSError:
        return False
    return True


class _MainThreadSigpipeGuard:
    """Temporarily ignore ``SIGPIPE`` on macOS while stdin writers run.

    Linux delivers the signal from a broken pipe write to the writing thread,
    so ``pthread_sigmask`` in that thread suffices.  macOS can deliver it to
    another unblocked thread; a host whose ``SIGPIPE`` is ``SIG_DFL`` would
    then terminate.  This guard, used only on the main thread when the host
    disposition is ``SIG_DFL``, sets ``SIG_IGN`` for the writer lifetime and
    restores it afterwards.  Nested guards share one process-wide change.
    """

    _lock = threading.Lock()
    _count = 0
    _changed = False
    _saved: Any = None

    def __init__(self) -> None:
        self._active = False

    def __enter__(self) -> _MainThreadSigpipeGuard:
        if sys.platform != "darwin" or not hasattr(signal, "SIGPIPE"):
            return self
        if threading.current_thread() is not threading.main_thread():
            return self
        cls = type(self)
        with cls._lock:
            try:
                if not cls._changed:
                    previous = signal.getsignal(signal.SIGPIPE)
                    if previous == signal.SIG_DFL:
                        signal.signal(signal.SIGPIPE, signal.SIG_IGN)
                        cls._saved = previous
                        cls._changed = True
                if cls._changed:
                    cls._count += 1
                    self._active = True
            except (OSError, ValueError):
                pass
        return self

    def __exit__(self, *_exc: object) -> None:
        if not self._active:
            return
        self._active = False
        cls = type(self)
        with cls._lock:
            cls._count -= 1
            if cls._count == 0 and cls._changed:
                saved, cls._saved = cls._saved, None
                cls._changed = False
                with contextlib.suppress(OSError, ValueError):
                    signal.signal(signal.SIGPIPE, saved)


class _StdinWriter:
    """Feed *data* to a child's stdin descriptor and close it.

    The descriptor is made non-blocking when the platform allows it, and the
    write loop checks the stop event between small chunks, so a child that
    ignores stdin, exits early, or an escaped descendant holding the read end
    cannot pin a writer thread past ``execute()``.  Write errors (including
    ``EPIPE``) end the writer quietly: user stdin is data, never a runtime
    failure.  ``SIGPIPE`` is blocked in the writer thread, so a host that
    reset it to ``SIG_DFL`` is not killed by a child that exited early.

    Where ``os.set_blocking`` does not work on pipes (Windows, some Python
    builds) a write can block in the kernel and the stop event cannot be
    seen.  On Windows :meth:`stop_and_join` then closes the write end from the
    stopping thread once the join times out; closing the handle from another
    thread makes the pending ``WriteFile`` fail, so the writer ends.  This is
    best effort and untested on Windows: the thread is a daemon either way
    and holds no other resource.
    """

    _POLL_SECONDS = 0.005
    _CHUNK_BYTES = 16_384

    def __init__(self, fd: int, data: bytes, name: str = "codecell-stdin-write") -> None:
        self._fd = fd
        self._data = memoryview(data)
        self._stop = threading.Event()
        self._started = False
        self._nonblocking = False
        self._close_lock = threading.Lock()
        self._sigpipe_guard: _MainThreadSigpipeGuard | None = None
        self._thread = threading.Thread(target=self._run, name=name, daemon=True)

    def start(self) -> None:
        guard: _MainThreadSigpipeGuard | None = None
        if not _disable_sigpipe_on_fd(self._fd):
            guard = _MainThreadSigpipeGuard()
            guard.__enter__()
        self._sigpipe_guard = guard
        try:
            try:
                os.set_blocking(self._fd, False)
                self._nonblocking = True
            except (AttributeError, OSError, ValueError):
                self._nonblocking = False
            self._thread.start()
            self._started = True
        except BaseException:
            self._sigpipe_guard = None
            if guard is not None:
                guard.__exit__(None, None, None)
            self._close_fd()
            raise

    def stop_and_join(self, timeout: float | None = None) -> None:
        """Stop the writer and join it for at most *timeout* seconds.

        On Windows, a writer still blocked in a write afterwards (no
        non-blocking mode) has its handle closed from here so the write
        errors out.  On POSIX the blocked write ends with ``EPIPE`` once the
        child's group is gone, and closing a descriptor another thread is
        using could hit a reused number, so nothing is closed.
        """
        self._stop.set()
        if self._started:
            self._thread.join(timeout)
            if self._thread.is_alive() and not self._nonblocking and os.name == "nt":
                self._close_fd()
                self._thread.join(timeout)
        # A writer still alive would keep the possibility of SIGPIPE, so the
        # guard is only released once the thread has ended.
        if not self._thread.is_alive():
            guard, self._sigpipe_guard = self._sigpipe_guard, None
            if guard is not None:
                guard.__exit__(None, None, None)

    def _close_fd(self) -> None:
        with self._close_lock:
            fd, self._fd = self._fd, -1
        if fd >= 0:
            with contextlib.suppress(OSError, ValueError):
                os.close(fd)

    def _run(self) -> None:
        _block_sigpipe_in_thread()
        try:
            view = self._data
            offset = 0
            total = len(view)
            while offset < total and not self._stop.is_set():
                fd = self._fd
                if fd < 0:
                    return
                try:
                    written = os.write(fd, view[offset : offset + self._CHUNK_BYTES])
                except BlockingIOError:
                    self._stop.wait(self._POLL_SECONDS)
                    continue
                except InterruptedError:
                    continue
                except (BrokenPipeError, OSError, ValueError):
                    return  # EPIPE: the reader is gone, which is a normal early exit
                if written <= 0:
                    return
                offset += written
        finally:
            self._close_fd()


class _PosixSpawnedProcess:
    """Minimal ``Popen``-like handle for a process started with posix_spawn.

    ``os.posix_spawn`` keeps the fast path ``subprocess.Popen`` loses when
    ``start_new_session=True`` is passed.  A waiter thread reaps the child
    so ``wait(timeout)`` can follow the caller's deadline.
    """

    def __init__(
        self,
        argv: list[str],
        pid: int,
        stdout_fd: int,
        stderr_fd: int,
        stdin_fd: int | None = None,
    ) -> None:
        self.args = argv
        self.pid = pid
        self.stdout_fd = stdout_fd
        self.stderr_fd = stderr_fd
        self.stdin_fd = stdin_fd
        self.returncode: int | None = None
        self._done = threading.Event()
        self._waiter: threading.Thread | None = None

    def start_waiter(self) -> None:
        """Start reaping the child (once); call after the pidfd pin is opened."""
        if self._waiter is not None:
            return
        self._waiter = threading.Thread(target=self._wait, name="codecell-wait", daemon=True)
        self._waiter.start()

    def _wait(self) -> None:
        try:
            while True:
                try:
                    _, status = os.waitpid(self.pid, 0)
                    break
                except InterruptedError:
                    continue
        except ChildProcessError:
            self.returncode = 1
        else:
            self.returncode = os.waitstatus_to_exitcode(status)
        self._done.set()

    def poll(self) -> int | None:
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        if timeout is None:
            self._done.wait()
        elif not self._done.wait(timeout):
            raise subprocess.TimeoutExpired(self.args, timeout)
        if self._waiter is not None:
            self._waiter.join()
        assert self.returncode is not None
        return self.returncode


def _posix_spawn_session(
    argv: list[str],
    *,
    env: Mapping[str, str] | None = None,
    cwd: str | None = None,
    stdin_data: bytes | None = None,
) -> _PosixSpawnedProcess | None:
    """Start *argv* in a new session with env/cwd/stdin via posix_spawn.

    Returns ``None`` when the fast path is unavailable or cannot honour the
    requested options, so the caller falls back to ``subprocess.Popen``.
    A *cwd* always takes the fallback: ``os.posix_spawn`` has no portable
    way to change directory.  ``setsid=True`` gives the same process group
    layout as ``Popen(start_new_session=True)``.

    ``stdin_data=None`` redirects fd 0 to ``os.devnull``; bytes are fed
    through a pipe whose write end is returned as ``stdin_fd``.
    """
    if not (
        sys.platform.startswith("linux")
        and hasattr(os, "posix_spawn")
        and os.path.dirname(argv[0])
    ):
        return None
    if cwd is not None:
        return None
    child_env = dict(os.environ) if env is None else dict(env)
    out_r, out_w = os.pipe()
    err_r, err_w = os.pipe()
    stdin_r: int | None = None
    stdin_w: int | None = None
    devnull: int | None = None
    try:
        if stdin_data is not None:
            stdin_r, stdin_w = os.pipe()
        else:
            devnull = os.open(os.devnull, os.O_RDONLY)
        # Close the read ends first: if a parent fd was closed, a pipe end
        # can land on 1 or 2 and must not later close a freshly dup2'd target.
        actions: list[tuple[Any, ...]] = [
            (os.POSIX_SPAWN_CLOSE, out_r),
            (os.POSIX_SPAWN_CLOSE, err_r),
        ]
        actions.extend(
            [
                (os.POSIX_SPAWN_DUP2, out_w, 1),
                (os.POSIX_SPAWN_DUP2, err_w, 2),
            ]
        )
        if stdin_r is not None:
            actions.append((os.POSIX_SPAWN_DUP2, stdin_r, 0))
            if stdin_r != 0:
                actions.append((os.POSIX_SPAWN_CLOSE, stdin_r))
        else:
            assert devnull is not None
            actions.append((os.POSIX_SPAWN_DUP2, devnull, 0))
            if devnull != 0:
                actions.append((os.POSIX_SPAWN_CLOSE, devnull))
        if hasattr(os, "POSIX_SPAWN_CLOSEFROM"):
            actions.append((os.POSIX_SPAWN_CLOSEFROM, 3))
        restore = tuple(
            getattr(signal, name)
            for name in ("SIGPIPE", "SIGXFZ", "SIGXFSZ")
            if hasattr(signal, name)
        )
        pid = os.posix_spawn(
            argv[0],
            argv,
            child_env,
            file_actions=actions,
            setsid=True,
            setsigdef=restore,
        )
    except OSError as exc:
        for fd in (out_r, out_w, err_r, err_w, stdin_r, stdin_w, devnull):
            _close_fd(fd)
        if exc.errno in (errno.ENOSYS, getattr(errno, "ENOTSUP", errno.ENOSYS)):
            return None
        raise
    except BaseException:
        for fd in (out_r, out_w, err_r, err_w, stdin_r, stdin_w, devnull):
            _close_fd(fd)
        raise
    for fd in (out_w, err_w, stdin_r, devnull):
        _close_fd(fd)
    return _PosixSpawnedProcess(argv, pid, out_r, err_r, stdin_w)


class Validator(ABC):
    """Base class for code validators.

    Each validator is the single source of truth for its language:
    it provides the language name, the interpreter command, and the
    validation logic.  The runtime infers everything from the validator.
    """

    @property
    @abstractmethod
    def lang(self) -> str:
        """Language identifier (e.g. ``"python"``)."""
        ...

    @property
    @abstractmethod
    def interpreter(self) -> list[str]:
        """Command to invoke the interpreter (e.g. ``[sys.executable, "-c"]``)."""
        ...

    @abstractmethod
    def validate(self, code: str) -> None:
        """Validate code before execution.

        Args:
            code: Source code string.

        Raises:
            ValueError: If the code contains constructs the check rejects.
            SyntaxError: If the code cannot be parsed.
        """
        ...


class NullValidator(Validator):
    """Validator that allows everything.  For trusted code only.

    Forces callers to make a deliberate security decision::

        runtime = SubprocessRuntime(NullValidator("python"))
    """

    def __init__(self, lang: str = "python") -> None:
        self._lang = lang

    @property
    def lang(self) -> str:
        return self._lang

    @property
    def interpreter(self) -> list[str]:
        if self._lang == "python":
            return [sys.executable, "-c"]
        return [self._lang, "-c"]

    def validate(self, code: str) -> None:
        pass


def _validate_dependency_validator(validator: Validator) -> None:
    """Require a Python validator command shaped like ``[executable, ..., "-c"]``.

    Dependency environments replace only the executable element with the
    leased venv interpreter, preserving any interpreter flags before ``-c``.
    Other shapes are refused with ``ValueError`` before any provisioning.
    """
    command = validator.interpreter
    if (
        not isinstance(command, (list, tuple))
        or len(command) < 2
        or any(not isinstance(part, str) or not part for part in command)
        or command[-1] != "-c"
    ):
        raise ValueError(
            "dependency environments require a Python validator interpreter command "
            f"ending in '-c' (for example [python, '-c']), got {command!r}"
        )


def _dependency_interpreter_argv(validator: Validator, executable: str, code: str) -> list[str]:
    """Build ``[executable, *validator_flags, code]`` preserving validator flags."""
    _validate_dependency_validator(validator)
    return [executable, *validator.interpreter[1:], code]


class BaseRuntime(ABC):
    """Abstract base for code execution runtimes.

    Subclasses decide the execution strategy (subprocess, container,
    etc.) and how namespace callables are made available to the
    executed code.

    The ``namespace`` is a plain ``dict[str, Callable]`` — this
    package has no knowledge of ``ToolProjection`` or ``ToolRegistry``.
    """

    def __init__(self, validator: Validator) -> None:
        self._validator = validator

    @property
    def lang(self) -> str:
        """Language of this runtime, inferred from the validator."""
        return self._validator.lang

    @abstractmethod
    def execute(
        self,
        code: str,
        *,
        namespace: dict[str, Callable[..., Any]] | None = None,
        timeout: float | None = None,
        env: Mapping[str, str] | None = None,
        cwd: str | os.PathLike[str] | None = None,
        workspace: str | os.PathLike[str] | None = None,
        stdin: str | bytes | None = None,
        dependencies: str | None = None,
        dependencies_kind: str = "requirements",
        dependencies_extra: str | None = None,
    ) -> CodeResult:
        """Execute code and return structured output.

        Args:
            code: Source code to execute.
            namespace: Mapping of name -> callable to inject into the
                execution namespace.  Support varies by language and
                runtime implementation.
            timeout: Maximum wall-clock seconds.  ``None`` means no limit.
            env: Child environment mapping.  ``None`` copies only the
                platform's safe allow-list from the caller's environment;
                a mapping replaces that default entirely (``{}`` is empty).
                Names must be non-empty ``str`` without ``=`` or NUL, values
                ``str`` without NUL, else :class:`ValueError`/:class:`TypeError`
                is raised before anything starts.
                Pass ``dict(os.environ)`` to restore full inheritance.
            cwd: Working directory for the child.  ``None`` inherits the
                caller's directory; relative paths resolve against the
                caller's directory at call time; a missing or non-directory
                path raises :class:`ValueError`.
            workspace: Scratch directory for the child, created (with
                parents) when missing and used as its working directory;
                contents persist after the call.  Cannot be combined with
                ``cwd``.
            stdin: Data fed to the child's standard input before EOF.
                ``str`` is encoded as UTF-8, ``bytes`` pass verbatim
                (``bytearray`` and ``memoryview`` are copied to ``bytes``);
                ``None`` points stdin at ``os.devnull`` (immediate EOF).
                Size is capped at :data:`MAX_INPUT_BYTES`.
            dependencies: Optional dependency manifest text
                (``requirements.txt`` by default, or ``pyproject.toml`` when
                ``dependencies_kind="pyproject"``).  ``None`` or ``""`` keeps
                the existing host-interpreter path.  A non-empty manifest is
                parsed before spawning, resolved to wheels for the current
                interpreter, provisioned or reused from codecell's disposable
                venv cache, and the code runs in that environment's
                interpreter.  Requires a Python validator; other languages
                raise :class:`NotImplementedError`.
            dependencies_kind: ``"requirements"`` (default) or
                ``"pyproject"``.
            dependencies_extra: Optional ``[project.optional-dependencies]``
                group name for ``pyproject`` manifests; invalid with
                ``"requirements"``.

        Returns:
            A :class:`CodeResult` with captured stdout, stderr, and
            exit information.

        Raises:
            AdmissionRejected: If process-wide admission control refuses the
                call before any process, lease, or cache entry is created.
                See :func:`codecell.configure_admission`.
        """
        ...


class SubprocessRuntime(BaseRuntime):
    """Execute code in a subprocess for crash isolation.

    The code is validated via the provided :class:`Validator`, then run
    in a fresh interpreter process.  That boundary isolates crashes,
    interpreter state, and caller memory; it does not isolate resource
    use or adversaries.  Child memory, CPU, and disk use are not
    limited, output is buffered in full before truncation, and
    ``timeout=None`` can block indefinitely.  See ``THREAT_MODEL.md``.

    Usage::

        from codecell import SubprocessRuntime
        from codecell.python import PythonValidator

        runtime = SubprocessRuntime(PythonValidator())
        result = runtime.execute("print(1 + 2)", timeout=10)
    """

    def execute(
        self,
        code: str,
        *,
        namespace: dict[str, Callable[..., Any]] | None = None,
        timeout: float | None = None,
        env: Mapping[str, str] | None = None,
        cwd: str | os.PathLike[str] | None = None,
        workspace: str | os.PathLike[str] | None = None,
        stdin: str | bytes | None = None,
        dependencies: str | None = None,
        dependencies_kind: str = "requirements",
        dependencies_extra: str | None = None,
    ) -> CodeResult:
        """Execute code in a subprocess.

        Args:
            code: Source code to execute.
            namespace: Mapping of name -> callable.  Not supported here:
                ``SubprocessRuntime`` has no call channel.  Use
                :class:`IpcSubprocessRuntime` for tool calls.
            timeout: Maximum wall-clock seconds before kill.  ``None`` is
                unbounded; ``0`` expires immediately.
            env: Child environment mapping.  ``None`` copies only the
                platform's safe allow-list from the caller's environment;
                a mapping replaces the default entirely.  Pass
                ``dict(os.environ)`` to restore full inheritance.
            cwd: Child working directory or ``None`` to inherit.  Relative
                paths resolve at call time; a missing or non-directory path
                raises :class:`ValueError`.
            workspace: Directory created (with parents) when missing and
                used as the child's working directory; its contents
                persist.  Cannot be combined with ``cwd``.
            stdin: Data fed to stdin before EOF (``str`` as UTF-8, ``bytes``
                verbatim); ``None`` gives immediate EOF.  Capped at
                :data:`MAX_INPUT_BYTES`.
            dependencies: Optional dependency manifest text.  ``None``,
                ``""``, or a manifest that parses to no requirements (only
                whitespace/comments) keeps the host interpreter.  Otherwise
                the manifest is parsed before spawning, resolved and
                provisioned into a leased disposable venv, and the code runs
                as ``[lease.interpreter, *validator_flags, code]``, replacing
                only the validator interpreter executable while preserving
                flags.  The host validator still validates the code and its
                interpreter command must be ``[executable, ..., "-c"]``.
                Requires a Python validator.
            dependencies_kind: ``"requirements"`` (default) or
                ``"pyproject"``.
            dependencies_extra: Optional pyproject extras group name.

        Returns:
            A :class:`CodeResult` with captured output.

        Raises:
            ValueError: If validation rejects the code, ``cwd`` is missing
                or not a directory, both ``cwd`` and ``workspace`` are set,
                or ``stdin`` exceeds :data:`MAX_INPUT_BYTES`.
            SyntaxError: If the code cannot be parsed.
            ManifestRejected: If the dependency manifest is refused.
            DependencyError: If resolution, provisioning, or the codecell
                integrity check fails.
            OfflineMiss: In offline mode when no cached environment (or
                configured wheelhouse) provides the manifest's wheels.
            AdmissionRejected: If process-wide admission control refuses the
                call before spawning a process or provisioning dependencies.
            NotImplementedError: If ``namespace`` is passed or
                ``dependencies`` is used with a non-Python validator.
        """
        self._validator.validate(code)

        if namespace:
            raise NotImplementedError(
                "SubprocessRuntime does not execute tool calls; use "
                "IpcSubprocessRuntime for namespace injection."
            )

        if dependencies is not None and not isinstance(dependencies, str):
            raise TypeError("dependencies must be a str or None")
        requirements = None
        if dependencies is not None and dependencies != "":
            if self.lang != "python":
                raise NotImplementedError(
                    f"dependency environments require a Python validator, not {self.lang!r}"
                )
            requirements = parse_dependency_manifest(
                dependencies, kind=dependencies_kind, extra=dependencies_extra
            )
            if not requirements:
                requirements = None
        if requirements is not None:
            _validate_dependency_validator(self._validator)

        resolved_env, child_cwd, stdin_bytes = _prepare_context(
            env, cwd, workspace, stdin, create_workspace=False
        )
        admission = acquire_execution(
            code=code,
            stdin_bytes=stdin_bytes,
            dependency_count=len(requirements) if requirements is not None else 0,
            timeout=timeout,
        )
        executed = False
        try:
            lease = None
            if requirements is not None:
                assert dependencies is not None
                with acquire_provisioning():
                    if workspace is not None:
                        assert child_cwd is not None
                        _create_workspace(child_cwd)
                    lease = lease_dependency_environment(
                        dependencies,
                        kind=dependencies_kind,
                        extra=dependencies_extra,
                        requirements=requirements,
                    )
            elif workspace is not None:
                assert child_cwd is not None
                _create_workspace(child_cwd)

            try:
                admission.begin_execution()
                argv = (
                    _dependency_interpreter_argv(self._validator, lease.interpreter, code)
                    if lease is not None
                    else [*self._validator.interpreter, code]
                )
                spawned = _posix_spawn_session(
                    argv, env=resolved_env, cwd=child_cwd, stdin_data=stdin_bytes
                )
                popen: subprocess.Popen[Any] | None = None
                if spawned is not None:
                    proc: Any = spawned
                else:
                    popen = subprocess.Popen(
                        argv,
                        stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        env=resolved_env,
                        cwd=child_cwd,
                        **_spawn_kwargs(),
                    )
                    proc = popen
                executed = True

                # The child exists from here on: any failure below must still kill
                # its group and close every descriptor, so all setup is inside the try.
                stdout_fd: int | None = None
                stderr_fd: int | None = None
                stdin_fd: int | None = None
                out: _PipeDrain | None = None
                err: _PipeDrain | None = None
                writer: _StdinWriter | None = None
                pidfd: int | None = None
                timed_out = False
                try:
                    if spawned is not None:
                        stdout_fd = spawned.stdout_fd
                        stderr_fd = spawned.stderr_fd
                        stdin_fd = spawned.stdin_fd
                    else:
                        assert popen is not None
                        assert popen.stdout is not None and popen.stderr is not None
                        if stdin_bytes is not None:
                            assert popen.stdin is not None
                            stdin_fd = os.dup(popen.stdin.fileno())
                            popen.stdin.close()
                    pidfd = _pin_pidfd(proc.pid)
                    if isinstance(proc, _PosixSpawnedProcess):
                        proc.start_waiter()
                    if popen is not None:
                        # Stream sources: the drain closes each stream exactly once.
                        out = _PipeDrain(popen.stdout, name="codecell-stdout-drain")
                        err = _PipeDrain(popen.stderr, name="codecell-stderr-drain")
                    else:
                        assert stdout_fd is not None and stderr_fd is not None
                        out = _PipeDrain(stdout_fd, name="codecell-stdout-drain")
                        err = _PipeDrain(stderr_fd, name="codecell-stderr-drain")
                    out.start()
                    err.start()
                    if stdin_bytes is not None:
                        assert stdin_fd is not None
                        writer = _StdinWriter(stdin_fd, stdin_bytes)
                        stdin_fd = None  # the writer owns it now, also if start() fails
                        writer.start()
                    try:
                        proc.wait(timeout=timeout)
                    except subprocess.TimeoutExpired:
                        timed_out = True
                finally:
                    try:
                        try:
                            if isinstance(proc, _PosixSpawnedProcess):
                                proc.start_waiter()  # no-op when already running
                            _terminate_group(proc)
                        finally:
                            if writer is not None:
                                writer.stop_and_join(_DRAIN_JOIN_SECONDS)
                            _close_fd(stdin_fd)  # never handed to a writer
                            drains = [drain for drain in (out, err) if drain is not None]
                            for drain in drains:
                                drain.join(_DRAIN_GRACE_SECONDS)
                            for drain in drains:
                                drain.stop()
                            for drain in drains:
                                drain.join(_DRAIN_JOIN_SECONDS)
                                drain.close()
                            if out is None:
                                _close_fd(stdout_fd)
                            if err is None:
                                _close_fd(stderr_fd)
                            if popen is not None:
                                for stream in (popen.stdin, popen.stdout, popen.stderr):
                                    if stream is not None:
                                        with contextlib.suppress(Exception):
                                            stream.close()
                    finally:
                        _close_fd(pidfd)

                assert out is not None and err is not None
                stdout = out.text()
                stderr = err.text()
                return_code = -1 if timed_out else int(proc.returncode)
                return CodeResult(
                    stdout=stdout,
                    stderr=stderr,
                    return_code=return_code,
                    timed_out=timed_out,
                )
            finally:
                if lease is not None:
                    lease.release()
        finally:
            admission.release(runtime="subprocess", measured=executed)


def _codec_failure_reply(line: str, exc: CodecError) -> str | None:
    """Return an error ``result`` for a ``call`` frame whose values do not decode.

    A frame that is not valid JSON, is not a call, or carries another
    protocol version gets no reply (``None``): only a well-formed call has a
    child waiting on the answer.
    """
    try:
        raw = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(raw, dict):
        return None
    if raw.get("type") != "call" or raw.get("protocol") != PROTOCOL_VERSION:
        return None
    return dumps(
        {
            "type": "result",
            "protocol": PROTOCOL_VERSION,
            "error": f"tool arguments could not be decoded: {exc}",
            "error_kind": "codec",
        }
    )


#: Longest tool-exception message sent to the child, in UTF-8 bytes.
_MAX_ERROR_BYTES = 4096

_TOOL_EVENT = "tool"
_LINE_EVENT = "line"
_EOF_EVENT = "eof"
_QUEUE_HIGH_WATER = 256
_TAIL_SECONDS = 1.0
_EXIT_WAIT_SECONDS = 1.0


class _BoundedText:
    """Accumulate streamed stdout, keeping only what the cap can use.

    Retains just over :data:`MAX_OUTPUT_BYTES` UTF-8 bytes (at most two
    more, when a character is cut) so :func:`truncate` yields exactly what
    it would for the full stream, including the marker.  Later text is
    discarded on arrival rather than buffered.
    """

    def __init__(self) -> None:
        self._parts: list[str] = []
        self._kept = 0

    def add(self, text: str) -> None:
        room = MAX_OUTPUT_BYTES + 1 - self._kept
        if room <= 0 or not text:
            return
        piece = clip_utf8(text, room)
        self._parts.append(piece)
        self._kept += len(piece.encode("utf-8", errors="replace"))

    def text(self) -> str:
        return truncate("".join(self._parts))


class _ToolCall:
    """One in-flight tool call, executed in a worker thread."""

    def __init__(self, call_id: int, name: str, deadline: float | None) -> None:
        self.call_id = call_id
        self.name = name
        self.deadline = deadline
        self.reply: str | None = None


def _send_frame(
    proc: subprocess.Popen[Any], text: str, timeout: float | None
) -> tuple[str, BaseException | None]:
    """Write one frame to the child's stdin without outlasting *timeout*.

    The write runs in a short-lived thread: a child that stops reading
    would otherwise block the pipe write past the caller's deadline.  A
    stuck writer is released when the child is killed (``BrokenPipeError``).

    Returns:
        ``("ok", None)``, ``("broken", exc)`` when the pipe is closed or
        failed, or ``("timeout", None)`` when the write did not finish.
    """
    outcome: list[BaseException | None] = []

    def run() -> None:
        _block_sigpipe_in_thread()  # EPIPE, not a fatal signal, if the child is gone
        stdin = proc.stdin
        try:
            assert stdin is not None
            stdin.write(text + "\n")
            stdin.flush()
        except (OSError, ValueError) as exc:
            with contextlib.suppress(OSError, ValueError):
                assert stdin is not None
                stdin.close()
            outcome.append(exc)
        else:
            outcome.append(None)

    use_fd_flag = False
    try:
        stdin_obj = getattr(proc, "stdin", None)
        if stdin_obj is not None:
            use_fd_flag = _disable_sigpipe_on_fd(stdin_obj.fileno())
    except (OSError, ValueError, AttributeError):
        use_fd_flag = False
    writer = threading.Thread(target=run, name="codecell-stdin-write", daemon=True)
    guard: _MainThreadSigpipeGuard | None = None
    if not use_fd_flag:
        guard = _MainThreadSigpipeGuard()
        guard.__enter__()
    try:
        writer.start()
        writer.join(None if timeout is None else max(timeout, 0.0))
    finally:
        if guard is not None and not writer.is_alive():
            guard.__exit__(None, None, None)
    if not outcome:
        return "timeout", None
    if outcome[0] is None:
        return "ok", None
    return "broken", outcome[0]


def _describe_exit(rc: int | None) -> str:
    """Describe how the child ended, for a failure message."""
    if rc is None:
        return "was still running and was terminated"
    if rc < 0:
        try:
            name = f" ({signal.Signals(-rc).name})"
        except ValueError:
            name = ""
        return f"was killed by signal {-rc}{name}"
    return f"exited with status {rc}"


def _failure_code(rc: int | None) -> int:
    """Return a non-zero return code for a child that ended without ``done``."""
    return rc if rc else 1


def _ingest_output(line: str, out: _BoundedText) -> dict[str, Any] | None:
    """Add the stdout of an ``out`` frame in *line*.

    Returns:
        The frame when it is a version-matching ``done``; ``None`` otherwise.
    """
    try:
        msg = loads(line)
    except (json.JSONDecodeError, CodecError, RecursionError):
        return None
    if not isinstance(msg, dict) or msg.get("protocol") != PROTOCOL_VERSION:
        return None
    if msg.get("type") == "out" and isinstance(msg.get("data"), str):
        out.add(msg["data"])
    elif msg.get("type") == "done":
        return msg
    return None


def _drain_tail(events: queue.Queue[tuple[str, Any]], out: _BoundedText) -> dict[str, Any] | None:
    """Collect output the child sent before it was killed.

    Returns:
        The ``done`` frame if one was already queued, else ``None``.
    """
    end = time.monotonic() + _TAIL_SECONDS
    while True:
        try:
            kind, payload = events.get(timeout=max(end - time.monotonic(), 0.0))
        except queue.Empty:
            return None
        if kind == _EOF_EVENT:
            return None
        if kind == _LINE_EVENT:
            msg = _ingest_output(payload, out)
            if msg is not None:
                return msg


def _result_from_done(msg: dict[str, Any], out: _BoundedText) -> CodeResult:
    """Build the :class:`CodeResult` for a genuine ``done`` frame."""
    # Older children put all stdout in ``done``.
    stdout = msg.get("stdout", "")
    out.add(stdout if isinstance(stdout, str) else str(stdout))
    stderr = msg.get("stderr", "")
    rc = msg.get("rc", 0)
    return CodeResult(
        stdout=out.text(),
        stderr=truncate(stderr if isinstance(stderr, str) else str(stderr)),
        return_code=rc if isinstance(rc, int) else 1,
        timed_out=False,
    )


def _result_frame(**fields: Any) -> dict[str, Any]:
    return {"type": "result", "protocol": PROTOCOL_VERSION, **fields}


def _error_frame(
    message: str, error_type: str | None = None, error_message: str | None = None
) -> str:
    """Encode an error ``result``.

    ``error`` keeps the pre-typed ``"<Type>: <message>"`` shape for older
    children; ``error_type`` and ``error_message`` are additive.
    """
    frame = _result_frame(error=message)
    if error_type is not None:
        frame["error_type"] = error_type
        frame["error_message"] = error_message if error_message is not None else message
    return dumps(frame)


def _marker_error(error_type: str, message: str) -> str:
    return _error_frame(f"{error_type}: {message}", error_type, message)


def _run_tool(
    fn: Callable[..., Any], args: list, kwargs: dict, ctx: contextvars.Context | None = None
) -> str:
    """Call *fn* (inside *ctx* when given) and encode the outcome as a ``result`` frame."""
    try:
        value = fn(*args, **kwargs) if ctx is None else ctx.run(fn, *args, **kwargs)
        return dumps(_result_frame(value=value), max_bytes=MAX_TOOL_VALUE_BYTES)
    except CodecError as exc:
        return dumps(_result_frame(error=str(exc), error_kind="codec"))
    except BaseException as exc:  # noqa: BLE001 - a worker thread must always answer
        name = type(exc).__name__
        try:
            detail = str(exc)
        except BaseException:  # noqa: BLE001 - a hostile __str__ must not lose the reply
            detail = "<unprintable exception>"
        detail = truncate(detail, _MAX_ERROR_BYTES)
        return _error_frame(f"{name}: {detail}", name, detail)


class IpcSubprocessRuntime(BaseRuntime):
    """Execute code in a subprocess with namespace callables via IPC.

    Unlike :class:`SubprocessRuntime`, which rejects namespace injection
    because it has no call channel, this runtime establishes a
    bidirectional JSON pipe so subprocess code can **actually call** the
    namespace functions.
    Tool execution always happens in the main process — only the
    LLM-generated code runs in the subprocess.

    Contract (see ``RUNTIME_CONTRACT.md``): this runtime is transport
    only for **tool semantics** — it never filters, authorizes, caches,
    or logs a tool call; the caller owns that.  It does own the
    **execution lifecycle**: wire framing and ordering, blocking until
    a call is answered, stdout capture, output truncation, and killing
    the child.  Tool arguments may be positional or keyword; arguments
    and results use the codec in :mod:`codecell.ipc._wire`.

    Benefits over in-process ``exec()``:
        - Crash isolation: a segfault or an uncaught exception cannot take
          down the caller
        - A wall-clock bound on the child when ``timeout`` is passed, also
          while a tool call is running; with ``timeout=None`` an infinite
          loop blocks the dispatch loop indefinitely, and an OOM can still
          reach the host OOM killer
        - No cloudpickle needed for tools
        - Tools run in the main process, so they can use its objects
          (connections, env), subject to the thread rules below

    Tool threads: each call runs in a worker thread so the overall
    ``timeout`` (and the optional per-call ``tool_timeout``) can fire while
    a slow tool is still running.  A running thread cannot be force-killed.
    After a timeout the child is killed, but the tool function may keep
    running to completion in the caller's process and may have side
    effects; ``execute()`` does not wait for it.

    Thread affinity: every call runs in a fresh worker thread, not in the
    thread that called ``execute()``.  The :mod:`contextvars` context of the
    ``execute()`` thread is copied into each call, so context variables
    carry over (writes stay inside the call).  Thread-bound state does not:
    ``threading.local`` values, ``sqlite3`` connections opened with the
    default ``check_same_thread``, and ``signal.signal`` (main thread only)
    behave as in any other thread.

    The wire protocol (``init`` / ``call`` / ``result`` / ``out`` /
    ``done``), its error semantics, and the backend compliance checklist
    are specified in ``RUNTIME_CONTRACT.md``, which is the single source of
    truth.  The bootstrap module docstring in ``codecell/ipc/_ipc_bootstrap.py``
    repeats a summary and is not authoritative.

    Usage::

        from codecell import IpcSubprocessRuntime
        from codecell.python import PythonValidator

        runtime = IpcSubprocessRuntime(PythonValidator())
        result = runtime.execute(
            "print(add(a=1, b=2))",
            namespace={"add": lambda a, b: a + b},
        )
        assert result.stdout.strip() == "3"
    """

    def execute(
        self,
        code: str,
        *,
        namespace: dict[str, Callable[..., Any]] | None = None,
        timeout: float | None = None,
        max_tool_calls: int | None = None,
        tool_timeout: float | None = None,
        env: Mapping[str, str] | None = None,
        cwd: str | os.PathLike[str] | None = None,
        workspace: str | os.PathLike[str] | None = None,
        stdin: str | bytes | None = None,
        dependencies: str | None = None,
        dependencies_kind: str = "requirements",
        dependencies_extra: str | None = None,
    ) -> CodeResult:
        """Execute code in a subprocess with IPC tool calling.

        Args:
            code: Source code to execute.
            namespace: Mapping of name -> callable.  These are callable
                from the subprocess code via IPC back to the main process.
                Arguments and results use the codec in :mod:`codecell.ipc._wire`;
                an unencodable value raises :class:`codecell.CodecError` at
                the call site.
            timeout: Maximum wall-clock seconds before kill, including time
                spent inside tool calls.  ``None`` is unbounded; ``0``
                expires immediately.  On expiry the child's process group is
                killed and the stdout and stderr received so far are
                returned.  A tool thread still running is abandoned, not
                stopped: it may run to completion and have side effects.
                :attr:`CodeResult.timeout_tool` names it.
            max_tool_calls: Maximum tool calls answered per execution.
                Calls beyond the limit get an error reply (``ToolError``
                with ``error_type == "ToolCallLimit"`` in the child).
                ``None`` is unlimited.
            tool_timeout: Maximum seconds per tool call.  On expiry the
                child gets an error reply (``error_type == "ToolTimeout"``)
                and continues; the tool thread is abandoned, not stopped,
                and its late result is discarded.  ``None`` is unlimited.
            env: Environment for the process that runs user code.  ``None``
                copies only the platform's safe allow-list from the
                caller's environment; a mapping replaces that default
                entirely.  Pass ``dict(os.environ)`` to restore full
                inheritance.
            cwd: Working directory for the process that runs user code.
                ``None`` inherits the caller's directory; relative paths
                resolve at call time; missing or non-directory raises
                :class:`ValueError`.
            workspace: Directory created (with parents) when missing and
                used as the user code's working directory; contents
                persist.  Cannot be combined with ``cwd``.
            stdin: Data fed to the user code's stdin before EOF (``str``
                UTF-8, ``bytes`` verbatim); ``None`` gives immediate EOF.
                Delivered on a separate path from the tool-call protocol and
                capped at :data:`MAX_INPUT_BYTES`.
            dependencies: Optional dependency manifest text.  ``None``,
                ``""``, or a manifest that parses to no requirements (only
                whitespace/comments) keeps the host interpreter.  Otherwise
                the manifest is parsed before spawning, resolved and
                provisioned into a leased disposable venv, and the user-code
                executor process starts with ``lease.interpreter`` while the
                supervisor stays on the parent's interpreter (it owns the host
                protocol).  The Python validator's interpreter command must
                be shaped ``[executable, ..., "-c"]``.
                The launcher loads the parent's ``codecell`` package through a
                controlled file-location spec so stdlib and venv site-packages
                stay ahead of host packages during bootstrap; ``env`` still
                applies to the executor and never carries the interpreter
                path.  Requires a Python validator.
            dependencies_kind: ``"requirements"`` (default) or
                ``"pyproject"``.
            dependencies_extra: Optional pyproject extras group name.

        Returns:
            A :class:`CodeResult` with captured output.  A child that ends
            without a ``done`` frame (``os._exit``, a fatal signal) yields a
            non-zero ``return_code`` and a message on ``stderr``; the output
            streamed before it ended is kept.

        Raises:
            ValueError: If validation rejects the code, if
                ``max_tool_calls`` is negative or ``tool_timeout`` is not
                positive, if ``cwd`` is missing or not a directory, if both
                ``cwd`` and ``workspace`` are set, or if ``stdin`` exceeds
                :data:`MAX_INPUT_BYTES`.
            SyntaxError: If the code cannot be parsed.
            ManifestRejected: If the dependency manifest is refused.
            DependencyError: If resolution, provisioning, or the codecell
                integrity check fails.
            OfflineMiss: In offline mode when no cached environment (or
                configured wheelhouse) provides the manifest's wheels.
            AdmissionRejected: If process-wide admission control refuses the
                call before spawning a process or provisioning dependencies.
            NotImplementedError: If namespace is passed for non-Python, or
                ``dependencies`` is used with a non-Python validator.
        """
        self._validator.validate(code)

        if max_tool_calls is not None and max_tool_calls < 0:
            raise ValueError("max_tool_calls must be >= 0 or None")
        if tool_timeout is not None and tool_timeout <= 0:
            raise ValueError("tool_timeout must be > 0 or None")

        if namespace and self.lang != "python":
            raise NotImplementedError(
                f"IPC namespace is not supported for {self.lang!r}. "
                "Only Python runtimes support callable namespace."
            )

        if dependencies is not None and not isinstance(dependencies, str):
            raise TypeError("dependencies must be a str or None")
        requirements = None
        if dependencies is not None and dependencies != "":
            if self.lang != "python":
                raise NotImplementedError(
                    f"dependency environments require a Python validator, not {self.lang!r}"
                )
            requirements = parse_dependency_manifest(
                dependencies, kind=dependencies_kind, extra=dependencies_extra
            )
            if not requirements:
                requirements = None
        if requirements is not None:
            _validate_dependency_validator(self._validator)

        resolved_env, child_cwd, stdin_bytes = _prepare_context(
            env, cwd, workspace, stdin, create_workspace=False
        )
        stdin_b64 = (
            base64.b64encode(stdin_bytes).decode("ascii") if stdin_bytes is not None else None
        )

        # Build tool_docs: {name: docstring} for the IPC stubs
        tool_docs: dict[str, str | None] = {}
        if namespace:
            for name, fn in namespace.items():
                tool_docs[name] = getattr(fn, "__doc__", None)

        admission = acquire_execution(
            code=code,
            stdin_bytes=stdin_bytes,
            dependency_count=len(requirements) if requirements is not None else 0,
            timeout=timeout,
        )
        executed = False
        try:
            lease = None
            if requirements is not None:
                assert dependencies is not None
                with acquire_provisioning():
                    if workspace is not None:
                        assert child_cwd is not None
                        _create_workspace(child_cwd)
                    lease = lease_dependency_environment(
                        dependencies,
                        kind=dependencies_kind,
                        extra=dependencies_extra,
                        requirements=requirements,
                    )
            elif workspace is not None:
                assert child_cwd is not None
                _create_workspace(child_cwd)

            try:
                admission.begin_execution()
                # The parent is non-dumpable while the child tree runs (Linux), so
                # the executor cannot reopen the parent's pipe ends via /proc.
                with _non_dumpable_parent():
                    # Spawn subprocess running the bootstrap script
                    proc = subprocess.Popen(
                        _bootstrap_command(lease.interpreter)
                        if lease is not None
                        else _bootstrap_command(),
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        env=_default_env(),
                        **_spawn_kwargs(),
                    )
                    executed = True
                    pidfd: int | None = None
                    drain: _PipeDrain | None = None
                    result: CodeResult | None = None
                    try:
                        pidfd = _pin_pidfd(proc.pid)
                        assert proc.stderr is not None
                        drain = _PipeDrain(proc.stderr)
                        drain.start()
                        result = self._dispatch_loop(
                            proc,
                            code,
                            tool_docs,
                            namespace or {},
                            timeout,
                            max_tool_calls,
                            tool_timeout,
                            env=resolved_env,
                            cwd=child_cwd,
                            stdin_b64=stdin_b64,
                        )
                    finally:
                        # Give the leader a bounded chance to finish its own shutdown
                        # (atexit handlers), then tear down anything left in the group.
                        # The nested finally keeps teardown running even when the
                        # exception that brought us here (e.g. KeyboardInterrupt) is
                        # still in flight.
                        try:
                            # On cancellation the child is torn down at once; the
                            # atexit window only helps a child that is finishing.
                            if result is not None:
                                with contextlib.suppress(subprocess.TimeoutExpired):
                                    proc.wait(timeout=_ATEXIT_SECONDS)
                        finally:
                            try:
                                _terminate_group(proc)
                            finally:
                                try:
                                    # Descendants may have inherited stderr; only after
                                    # the group is gone is EOF guaranteed.  An escaped
                                    # descendant can hold the pipe open, so the wait
                                    # is bounded and the drain is stopped afterwards.
                                    try:
                                        if drain is not None:
                                            drain.join(_DRAIN_GRACE_SECONDS)
                                    finally:
                                        if drain is not None:
                                            drain.stop()
                                            drain.join(_DRAIN_JOIN_SECONDS)
                                finally:
                                    _close_fd(pidfd)

                    assert result is not None and drain is not None
                    drained, clipped = drain.snapshot()
                    if not drained and not clipped:
                        return result
                    return CodeResult(
                        stdout=result.stdout,
                        stderr=_merge_stderr(drained, clipped, result.stderr),
                        return_code=result.return_code,
                        timed_out=result.timed_out,
                        timeout_tool=result.timeout_tool,
                    )
            finally:
                if lease is not None:
                    lease.release()
        finally:
            admission.release(runtime="ipc", measured=executed)

    def _dispatch_loop(
        self,
        proc: subprocess.Popen,
        code: str,
        tool_docs: dict[str, str | None],
        namespace: dict[str, Callable[..., Any]],
        timeout: float | None,
        max_tool_calls: int | None = None,
        tool_timeout: float | None = None,
        *,
        env: Mapping[str, str] | None = None,
        cwd: str | None = None,
        stdin_b64: str | None = None,
    ) -> CodeResult:
        """Main-process dispatch loop: forward tool calls, collect output.

        A reader thread turns the child's stdout lines into events on one
        queue; tool worker threads post completion events to the same
        queue.  The loop therefore blocks in a single ``get`` bounded by
        the overall deadline and the in-flight call's own deadline, so
        neither a busy child nor a slow tool can outlast ``timeout``.
        """
        assert proc.stdin is not None
        assert proc.stdout is not None

        events: queue.Queue[tuple[str, Any]] = queue.Queue()
        stop = threading.Event()
        out = _BoundedText()
        deadline = time.monotonic() + timeout if timeout is not None else None

        def remaining() -> float | None:
            return None if deadline is None else deadline - time.monotonic()

        def reader() -> None:
            try:
                for line in proc.stdout:  # ty: ignore[not-iterable]
                    # Backpressure: stop reading (so the child's pipe fills)
                    # instead of queueing without bound.
                    while events.qsize() > _QUEUE_HIGH_WATER and not stop.is_set():
                        time.sleep(0.005)
                    if stop.is_set():
                        return
                    events.put((_LINE_EVENT, line))
            except (ValueError, OSError):
                pass  # pipe closed
            events.put((_EOF_EVENT, None))

        def timed_out_result(tool: str | None) -> CodeResult:
            _terminate_group(proc)
            _drain_tail(events, out)
            return CodeResult(
                stdout=out.text(),
                stderr="",
                return_code=-1,
                timed_out=True,
                timeout_tool=tool,
            )

        def failure(
            message: str, rc: int = 1, *, eof_seen: bool = False, prefer_done: bool = False
        ) -> CodeResult:
            _terminate_group(proc)
            if not eof_seen:  # after EOF the queue holds nothing more to wait for
                done = _drain_tail(events, out)
                if done is not None and prefer_done:
                    # The child finished; only the reply or the exit wait failed.
                    return _result_from_done(done, out)
            return CodeResult(stdout=out.text(), stderr=truncate(message), return_code=rc)

        def child_ended(prefix: str = "", *, eof_seen: bool = False) -> CodeResult:
            """The child is gone (or gone silent) without a ``done`` frame."""
            try:
                rc: int | None = proc.wait(timeout=_EXIT_WAIT_SECONDS)
            except subprocess.TimeoutExpired:
                rc = None
            result = failure(
                f"{prefix}Child process {_describe_exit(rc)} without sending a result\n",
                _failure_code(rc),
                eof_seen=eof_seen,
                prefer_done=True,
            )
            return result

        def send(text: str) -> CodeResult | None:
            """Send a frame; return a finished result if that is no longer possible."""
            status, exc = _send_frame(proc, text, remaining())
            if status == "ok":
                return None
            if status == "timeout":
                return timed_out_result(None)
            return child_ended(f"Could not write to the child ({type(exc).__name__}: {exc}). ")

        reader_thread = threading.Thread(target=reader, name="codecell-reader", daemon=True)
        reader_thread.start()

        try:
            init_fields: dict[str, Any] = {
                "type": "init",
                "protocol": PROTOCOL_VERSION,
                "tools": tool_docs,
                "code": code,
            }
            if env is not None:
                init_fields["env"] = env
            if cwd is not None:
                init_fields["cwd"] = cwd
            if stdin_b64 is not None:
                init_fields["stdin"] = stdin_b64
            init_msg = dumps(init_fields)
            early = send(init_msg)
            if early is not None:
                return early

            inflight: _ToolCall | None = None
            calls_seen = 0
            next_call_id = 0

            while True:
                now = time.monotonic()
                if deadline is not None and now >= deadline:
                    return timed_out_result(inflight.name if inflight else None)
                if (
                    inflight is not None
                    and inflight.deadline is not None
                    and now >= inflight.deadline
                ):
                    # Abandon the thread; its late reply is discarded
                    # because no in-flight call carries its id any more.
                    message = f"tool exceeded tool_timeout of {tool_timeout}s"
                    inflight = None
                    failed = send(_marker_error("ToolTimeout", message))
                    if failed is not None:
                        return failed
                    continue

                limits = []
                if deadline is not None:
                    limits.append(deadline - now)
                if inflight is not None and inflight.deadline is not None:
                    limits.append(inflight.deadline - now)
                try:
                    kind, payload = events.get(timeout=max(min(limits), 0.0) if limits else None)
                except queue.Empty:
                    continue  # re-evaluate the deadlines at the top

                if kind == _EOF_EVENT:
                    return child_ended(eof_seen=True)

                if kind == _TOOL_EVENT:
                    if inflight is None or inflight.call_id != payload:
                        continue  # an abandoned call finished late
                    reply, inflight = inflight.reply, None
                    assert reply is not None
                    failed = send(reply)
                    if failed is not None:
                        return failed
                    continue

                try:
                    msg = loads(payload)
                except (json.JSONDecodeError, RecursionError):
                    # User code or an escaped descendant wrote to the channel.
                    # Ignore garbage rather than failing the whole cell.
                    continue
                except CodecError as exc:
                    # The line is JSON but a tagged value in it does not decode.
                    # If it is a call, the child is blocked waiting for a reply:
                    # answer with the codec error instead of dropping the frame.
                    reply = _codec_failure_reply(payload, exc)
                    if reply is not None:
                        failed = send(reply)
                        if failed is not None:
                            return failed
                    continue
                if not isinstance(msg, dict):
                    continue

                if msg.get("protocol") != PROTOCOL_VERSION:
                    return failure(
                        f"Protocol mismatch: child sent {msg.get('protocol')!r}, "
                        f"expected {PROTOCOL_VERSION}\n"
                    )

                msg_type = msg.get("type")

                if msg_type == "out":
                    data = msg.get("data")
                    if isinstance(data, str):
                        out.add(data)
                    continue

                if msg_type == "done":
                    return _result_from_done(msg, out)

                if msg_type != "call":
                    continue

                if inflight is not None:
                    return failure(
                        "Protocol violation: child sent a call while another was in flight\n"
                    )

                tool_name = msg.get("tool")
                args = msg.get("args", [])
                kwargs = msg.get("kwargs", {})
                problem = None
                if not isinstance(tool_name, str):
                    problem = "'tool' must be a string"
                elif not isinstance(args, list):
                    problem = "'args' must be an array"
                elif not isinstance(kwargs, dict):
                    problem = "'kwargs' must be an object"
                if problem is not None:
                    failed = send(
                        _marker_error("MalformedCall", f"malformed call frame: {problem}")
                    )
                    if failed is not None:
                        return failed
                    continue
                assert isinstance(tool_name, str)

                calls_seen += 1
                if max_tool_calls is not None and calls_seen > max_tool_calls:
                    failed = send(
                        _marker_error(
                            "ToolCallLimit",
                            f"max_tool_calls={max_tool_calls} exceeded",
                        )
                    )
                    if failed is not None:
                        return failed
                    continue

                fn = namespace.get(tool_name)
                if fn is None:
                    failed = send(_error_frame(f"Unknown tool: {tool_name}"))
                    if failed is not None:
                        return failed
                    continue

                next_call_id += 1
                call = _ToolCall(
                    next_call_id,
                    tool_name,
                    time.monotonic() + tool_timeout if tool_timeout is not None else None,
                )
                inflight = call
                # Snapshot on this (the execute()) thread; one copy per call,
                # since a Context cannot be entered by two threads at once.
                ctx = contextvars.copy_context()

                def work(
                    call: _ToolCall = call,
                    fn: Callable[..., Any] = fn,
                    args: list = args,
                    kwargs: dict = kwargs,
                    ctx: contextvars.Context = ctx,
                ) -> None:
                    try:
                        call.reply = _run_tool(fn, args, kwargs, ctx)
                    except BaseException as exc:  # noqa: BLE001 - never leave the call unanswered
                        call.reply = _marker_error("ToolError", type(exc).__name__)
                    finally:
                        events.put((_TOOL_EVENT, call.call_id))

                threading.Thread(target=work, name="codecell-tool", daemon=True).start()
        finally:
            stop.set()
