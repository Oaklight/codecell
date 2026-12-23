"""Disposable venv provisioning and the TTL cache (#45).

Design
------

* ``EnvironmentCache`` is constructed once with a frozen :class:`DepsConfig`.
  It never reads environment variables after construction and exposes no
  configuration setters.  When ``config.cache_dir`` is ``None`` the per-OS
  default root is resolved once in ``__init__``.

* Cache layout under the root (all directories created mode ``0700`` on
  POSIX)::

      <root>/envs/<key>/venv/          # disposable virtual environment
      <root>/envs/<key>/manifest.json  # created/last_used, key inputs, hashes
      <root>/envs/<key>/building       # build marker, present until publish
      <root>/locks/<key>.lock          # advisory lock (O_CREAT|O_EXCL file)
      <root>/tmp/build-*/              # temporary wheel download area
      <root>/manifests/<key>.json      # cache-side manifest index (see _deps_runtime)
      <root>/last_sweep                # throttle timestamp for ``sweep()``

  ``EnvironmentCache`` constructs and validates ``envs/``, ``tmp/``, ``locks/``
  and ``manifests/`` with the shared ``check_cache_root``/``secure_mkdir``
  policy: each is a real directory owned by the current euid and not group- or
  world-writable, and on POSIX every ancestor below the user's home boundary
  is checked.  A symlinked layout directory is refused at construction, before
  provisioning, so manifest-index writes cannot fail later for a directory
  policy mismatch.

  ``<key>`` is the first 24 hex characters of the SHA-256 of the
  JSON-encoded key inputs; the manifest stores the full 64-character digest.
  Key inputs are derived from the running interpreter (``format_version``,
  implementation, Python version, platform tag, ABI/SOABI, libc,
  free-threaded and PyPy ABI facts, pip version) plus
  ``ResolvedSet.spec_hash()`` and ``wheel_digests`` (a digest over the sorted
  wheel digests).  A resolved set whose implementation, Python major.minor,
  platform or wheel tags do not match the running interpreter is rejected
  (``interpreter-mismatch``).

* ``manifest.json`` uses the canonical entry-manifest API from
  ``_deps_integrity`` (``write_entry_manifest``; no separate format).  The
  ``building`` marker is removed first so it is not part of the hashed tree,
  then the manifest is written; ``created`` and ``last_used`` are stamped with
  the cache clock immediately afterwards so an injected clock stays
  deterministic.  Venvs are not relocatable, so the venv is built directly at
  its final path ``envs/<key>/venv`` under the per-key lock: entry-point script
  shebangs and ``activate`` scripts point at the final interpreter path, and
  wheel-provided scripts work without rewriting.  ``python -m`` is always
  safe.  Readers and sweep ignore entries containing ``building``; a leftover
  directory whose marker is older than ``lock_stale_seconds`` is an orphan and
  is removed.  On any failure (including ``KeyboardInterrupt``) the whole
  entry directory is removed.  Its format (canonical format 1) is::

      {
        "format": 1,
        "created": 1700000000.0,
        "last_used": 1700000100.0,
        "key": "<sha256 hex>",
        "version": 1,
        "key_inputs": {
          "format_version": 2,
          "implementation": "cpython",
          "python": "3.12.3",
          "platform": "linux_x86_64",
          "abi": "cpython-312-x86_64-linux-gnu",
          "libc": "glibc 2.39",
          "pip_version": "24.0",
          "spec_hash": "<sha256 hex>",
          "wheel_digests": "<sha256 hex>"
        },
        "interpreter": "venv/bin/python",
        "wheels": [
          {"name": "pkg", "version": "1.0", "filename": "pkg-1.0-py3-none-any.whl",
           "sha256": "<sha256 hex>"}
        ],
        "files": [
          {"path": "venv/lib/python3.12/site-packages/pkg.py",
           "sha256": "<sha256 hex>", "size": 123},
          {"path": "venv/bin/python3", "symlink": "external"}
        ]
      }

  Every file and symlink below the entry except the root ``manifest.json`` is
  listed, including bytecode, sorted by POSIX-style relative path.  Regular
  files have ``path``, ``sha256`` and ``size``; a symlink has ``path`` and
  ``symlink`` holding the relative target when it stays inside the entry or
  ``"external"`` for absolute/escaping targets (never the raw absolute path).
  ``read_entry_manifest`` validates strictly and non-finite timestamps
  invalidate an entry.  Cache hits are verified with ``verify_cache_entry``
  (exact set equality over the tree) before reuse; a mismatch discards the
  entry and rebuilds once, and a verification failure after rebuilding raises
  ``DependencyError`` (``reason="integrity-failed"``).  Entries with a live
  lease are not re-verified on hit because their transient ``inuse/`` markers
  are inside the entry; a new lease verifies before attaching its marker.

* TTL sweep uses two clocks and the intersection rule: an entry survives only
  while ``now - last_used <= entry_idle_ttl`` **and**
  ``now - created <= cache_ttl``.  Expired entries are removed first, then the
  oldest entries (by ``last_used``) until the whole cache (including
  ``<root>/tmp``) is under ``cache_max_bytes``.  Entries whose lock file is
  held by an active run are never deleted.  ``sweep()`` also collects aged
  orphan ``tmp/build-*`` trees (under that key's lock when named), stale
  ``.sweep-*.tmp`` files and stale ``locks/*.lock`` files, runs at construction
  and before provisioning, and is throttled by ``last_sweep`` to at most once
  per ``sweep_interval`` seconds (a future-dated timestamp is treated as due).
  Timestamp-write failures warn with ``RuntimeWarning`` instead of failing.

* Leases protect a provisioned entry while user code runs: the per-key lock
  is released before user code executes, so ``lease_for(resolved)`` returns a
  context manager object whose ``.interpreter`` is the interpreter and which
  writes a marker ``<entry>/inuse/<pid>-<token>``.  A daemon heartbeat thread
  touches the marker mtime every ``lease_heartbeat`` seconds (default 30).
  ``release()`` stops the thread and removes the marker.  A marker is stale
  when it is older than ``lease_stale_seconds`` (default 180) and its pid is
  dead on the same host, or it is older than the threshold and has no
  verifiable live pid on this host (no heartbeat).  Sweep, the hit-path expiry
  rebuild and size-cap eviction never remove an entry with a live lease; an
  expired entry is evicted after the lease ends.  ``interpreter_for(resolved)``
  is kept for simple use and takes no lease.

* Offline mode uses only cached entries or wheels present in
  ``config.wheelhouse``; a miss raises :class:`OfflineMiss` before any wheel
  source or network operation.  An injected ``wheel_source`` is ignored in
  offline mode.  Wheel fetching goes through the injectable
  :class:`WheelSource` protocol, whose ``fetch(wheel, dest_dir, *,
  timeout=None, max_bytes=None)`` receives the remaining build time and
  download-byte budget and enforces them while copying.  The default source
  online is a local wheelhouse when configured, otherwise
  :class:`NetworkWheelSource`; offline is always the local wheelhouse.

* Installs never touch the host interpreter and never run package code:
  wheels are downloaded/copied first, every wheel must declare a valid
  64-character lowercase hex ``sha256`` (empty raises ``no_digest``, malformed
  raises ``bad_digest``), the fetched file's SHA-256 is verified, and one
  wall-clock deadline from ``Budgets.install_timeout`` covers fetch, venv
  creation, pip probe, pip install and unzip fallback.  Subprocesses run with
  ``-I``, ``cwd`` set to the build staging directory and a scrubbed minimal
  environment (no ``PYTHONPATH``/``PYTHONSTARTUP``/``PYTHONHOME``/
  ``VIRTUAL_ENV``/``PIP_*``).  pip runs inside the venv with ``--isolated
  --no-index --no-deps --only-binary=:all:``.  A pip probe failure other than
  "no module named pip" raises ``pip-probe-failed`` instead of silently
  falling back.  If pip is absent the wheels are unpacked into the venv's
  site-packages with strict checks: wheel tags must match the running
  interpreter, ``Root-Is-Purelib`` selects purelib or platlib, member names
  must be relative, have no ``..``, drive letter, backslash or NUL, use only
  the purelib/platlib/scripts/data/headers ``.data`` schemes, and must not
  collide with ``pyvenv.cfg`` or ``bin/python*``/``Scripts/python*``.  Symlink
  and special-file members are refused; each target must not already exist
  (not even as a dangling symlink), parent directories are created without
  following symlinks and ``realpath`` containment is checked against the venv
  root; the file is opened ``O_NOFOLLOW|O_CREAT|O_EXCL`` on POSIX
  (``O_CREAT|O_EXCL`` elsewhere).  Member count (``max_zip_members``, default
  20000), total unpacked bytes and per-member compression ratio
  (``max_compression_ratio``, default 200) are capped.  The fallback also
  rewrites ``#!python`` shebangs in ``.data/scripts``, generates
  ``console_scripts`` launchers only for dist-info directories extracted by
  this install (refusing duplicate script names), and writes ``INSTALLER``
  and ``RECORD``.  Extracted ``.pth`` files are executed by Python's ``site``
  module at interpreter startup (including ``import`` lines), so unzip
  fallback wheels are trusted exactly like pip-installed wheels.

* Platform notes: only Linux is verified during development.  Windows uses
  ``Scripts/python.exe`` and skips the POSIX owner/mode checks (group/world
  writability is not meaningful there); macOS uses ``bin/python`` and the
  same POSIX checks as Linux.  Locking is an ``O_CREAT|O_EXCL`` file with a
  stale-lock timeout, not ``fcntl``, so it behaves the same on all platforms;
  held locks refresh their mtime via a heartbeat thread, stale locks are
  broken with an atomic rename, and same-host pid liveness is checked before
  breaking.
"""

from __future__ import annotations

import base64
import contextlib
import csv
import hashlib
import hmac
import http.client
import io
import json
import math
import os
import platform
import shutil
import socket
import stat
import subprocess
import sys
import sysconfig
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import warnings
import zipfile
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Protocol

from . import _deps_manifest as _deps_manifest_module
from ._deps_integrity import (
    MANIFEST_INDEX_MAX_BYTES,
    MANIFEST_NAME,
    check_cache_root,
    default_cache_root,
    finite_json_number,
    read_entry_manifest,
    read_regular_json_file,
    secure_mkdir,
    touch_entry_manifest,
    verify_cache_entry,
    write_entry_manifest,
)
from ._deps_manifest import (
    _HTTP_TIMEOUT,
    _SameHostRedirectHandler,
    _validate_fetch_url,
)
from ._deps_types import (
    BudgetExceeded,
    DependencyError,
    DepsConfig,
    IntegrityError,
    OfflineMiss,
    ResolvedSet,
    ResolvedWheel,
)

#: Name of the per-entry manifest inside each cached environment (canonical
#: name from ``_deps_integrity``).
ENTRY_MANIFEST_NAME = MANIFEST_NAME

_MANIFEST_VERSION = 1
_KEY_FORMAT_VERSION = 2
_CACHE_KEY_HEX = 24
_ENVS_DIR = "envs"
_TMP_DIR = "tmp"
_LOCKS_DIR = "locks"
_MANIFESTS_DIR = "manifests"
_VENV_DIR = "venv"
_INUSE_DIR = "inuse"
_BUILDING_MARKER = "building"
_LAST_SWEEP_FILE = "last_sweep"
_INSTALLER_NAME = "codecell"
_LOCK_POLL_SECONDS = 0.05
_HASH_CHUNK = 65536
_SUBPROCESS_ENV_KEYS = (
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "TMPDIR",
    "HOME",
    "USERPROFILE",
)


class WheelSource(Protocol):
    """Source of concrete wheel files for a resolved dependency set."""

    def fetch(
        self,
        wheel: ResolvedWheel,
        dest_dir: str,
        *,
        timeout: float | None = None,
        max_bytes: int | None = None,
    ) -> str:
        """Put *wheel* into *dest_dir* and return the local wheel path.

        ``timeout`` is the remaining wall-clock budget and ``max_bytes`` the
        remaining download-byte budget for this fetch.  Implementations should
        enforce both while copying; callers enforce them again afterwards.
        """
        ...


CommandRunner = Callable[..., subprocess.CompletedProcess[str]]
TimeFn = Callable[[], float]


def _default_command_runner(
    argv: Sequence[str],
    *,
    timeout: float,
    env: Mapping[str, str] | None = None,
    cwd: str | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(argv),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        env=None if env is None else dict(env),
        cwd=cwd,
    )


def _clean_subprocess_env() -> dict[str, str]:
    """Return a minimal environment without Python or pip override variables."""
    env = {key: os.environ[key] for key in _SUBPROCESS_ENV_KEYS if key in os.environ}
    env.setdefault("PATH", os.defpath)
    return env


class _WheelhouseSource:
    """Default wheel source: copy wheels from a local directory only."""

    def __init__(self, wheelhouse: str | None, *, offline: bool) -> None:
        self._wheelhouse = wheelhouse
        self._offline = offline

    def fetch(
        self,
        wheel: ResolvedWheel,
        dest_dir: str,
        *,
        timeout: float | None = None,
        max_bytes: int | None = None,
    ) -> str:
        if not self._wheelhouse:
            raise DependencyError(
                "no wheel source configured: set config.wheelhouse for a local "
                "wheelhouse or leave it unset for network wheel fetching",
                package=wheel.name,
                reason="no-wheel-source",
            )
        _validate_wheelhouse(self._wheelhouse)
        filename = os.path.basename(wheel.filename)
        if filename != wheel.filename or filename in ("", ".", ".."):
            raise DependencyError(
                f"invalid wheel filename {wheel.filename!r}",
                package=wheel.name,
                reason="invalid-wheel-filename",
            )
        if max_bytes is not None and max_bytes < 0:
            raise BudgetExceeded(
                "wheel download byte budget is exhausted",
                package=wheel.name,
                reason="download-size",
            )
        source = os.path.join(self._wheelhouse, filename)
        if not os.path.isfile(source):
            message = f"wheel {filename} is not available in the local wheelhouse"
            if self._offline:
                raise OfflineMiss(message, package=wheel.name, reason="offline-miss")
            raise DependencyError(message, package=wheel.name, reason="wheel-missing")
        os.makedirs(dest_dir, mode=0o700, exist_ok=True)
        destination = os.path.join(dest_dir, filename)
        deadline = None if timeout is None else time.monotonic() + max(0.0, timeout)
        written = 0
        try:
            with open(source, "rb") as incoming, open(destination, "wb") as outgoing:
                while chunk := incoming.read(_HASH_CHUNK):
                    if deadline is not None and time.monotonic() > deadline:
                        raise BudgetExceeded(
                            f"copying wheel {filename} timed out",
                            package=wheel.name,
                            reason="timeout",
                        )
                    written += len(chunk)
                    if max_bytes is not None and written > max_bytes:
                        raise BudgetExceeded(
                            f"wheel {filename} exceeds the remaining download byte budget",
                            package=wheel.name,
                            reason="download-size",
                        )
                    outgoing.write(chunk)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(destination)
            raise
        return destination


_IMPORTED_VALIDATE_FETCH_URL = _validate_fetch_url


def _validate_wheel_url(url: str) -> str:
    validator: Any = _validate_fetch_url
    if validator is _IMPORTED_VALIDATE_FETCH_URL:
        validator = _deps_manifest_module._validate_fetch_url
    return validator(url)


class NetworkWheelSource:
    """Wheel source that downloads resolved wheels over HTTP(S).

    The URL comes from :attr:`ResolvedWheel.url`.  It is validated with the
    resolver's shared fetch-URL policy before opening (``https`` for public
    hosts, ``http`` only for loopback; redirects are re-validated by the same
    policy).  The download enforces the remaining ``timeout`` and
    ``max_bytes`` while reading, requires and verifies the wheel's sha256,
    and publishes the file into *dest_dir* with an atomic rename; a failed
    download leaves no partial file.  The cache never selects this source in
    offline mode.
    """

    def __init__(self, *, timeout: float = _HTTP_TIMEOUT) -> None:
        self._default_timeout = float(timeout)

    def fetch(
        self,
        wheel: ResolvedWheel,
        dest_dir: str,
        *,
        timeout: float | None = None,
        max_bytes: int | None = None,
    ) -> str:
        digest = _validate_wheel_digest(wheel)
        filename = wheel.filename
        if (
            os.path.basename(filename) != filename
            or filename in ("", ".", "..")
            or "\\" in filename
        ):
            raise DependencyError(
                f"invalid wheel filename {filename!r}",
                package=wheel.name,
                reason="invalid-wheel-filename",
            )
        url = wheel.url
        if not isinstance(url, str) or not url:
            raise DependencyError(
                f"wheel {filename} has no download URL",
                package=wheel.name,
                reason="no-wheel-url",
            )
        validated = _validate_wheel_url(url)
        host = (urllib.parse.urlsplit(validated).hostname or "").lower()
        if max_bytes is not None and max_bytes < 0:
            raise BudgetExceeded(
                "wheel download byte budget is exhausted",
                package=wheel.name,
                reason="download-size",
            )
        now = time.monotonic()
        deadline = None if timeout is None else now + max(0.0, float(timeout))
        if deadline is not None and deadline <= now:
            raise BudgetExceeded(
                f"downloading wheel {filename} timed out",
                package=wheel.name,
                reason="timeout",
            )
        socket_timeout = self._default_timeout
        if deadline is not None:
            socket_timeout = max(0.001, min(socket_timeout, deadline - now))
        opener = urllib.request.build_opener(_SameHostRedirectHandler(host))
        request = urllib.request.Request(
            validated,
            headers={
                "Accept": "application/octet-stream, */*;q=0.1",
                "User-Agent": "codecell-deps/0.1",
            },
        )
        os.makedirs(dest_dir, mode=0o700, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=f".{filename}.", suffix=".tmp", dir=dest_dir)
        hasher = hashlib.sha256()
        total = 0
        try:
            if os.name == "posix":
                with contextlib.suppress(OSError):
                    os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as outgoing:
                fd = -1
                with opener.open(request, timeout=socket_timeout) as response:
                    while True:
                        if deadline is not None and time.monotonic() > deadline:
                            raise BudgetExceeded(
                                f"downloading wheel {filename} timed out",
                                package=wheel.name,
                                reason="timeout",
                            )
                        chunk = response.read(_HASH_CHUNK)
                        if not chunk:
                            break
                        total += len(chunk)
                        if max_bytes is not None and total > max_bytes:
                            raise BudgetExceeded(
                                f"wheel {filename} download exceeds the remaining "
                                "download byte budget",
                                package=wheel.name,
                                reason="download-size",
                            )
                        hasher.update(chunk)
                        outgoing.write(chunk)
                outgoing.flush()
            actual = hasher.hexdigest()
            if not hmac.compare_digest(actual, digest):
                raise DependencyError(
                    f"sha256 mismatch for {filename}: expected {digest}, got {actual}",
                    package=wheel.name,
                    reason="wheel-hash-mismatch",
                )
            destination = os.path.join(dest_dir, filename)
            os.replace(tmp_path, destination)
            tmp_path = None
            return destination
        except (BudgetExceeded, DependencyError):
            raise
        except urllib.error.HTTPError as exc:
            if deadline is not None and time.monotonic() > deadline:
                raise BudgetExceeded(
                    f"downloading wheel {filename} timed out",
                    package=wheel.name,
                    reason="timeout",
                ) from exc
            raise DependencyError(
                f"wheel download failed ({exc.code}): {validated}",
                package=wheel.name,
                reason="wheel-fetch-failed",
            ) from exc
        except (
            urllib.error.URLError,
            TimeoutError,
            OSError,
            ValueError,
            http.client.HTTPException,
        ) as exc:
            timed_out = isinstance(exc, TimeoutError) or isinstance(
                getattr(exc, "reason", None), TimeoutError
            )
            if timed_out or (deadline is not None and time.monotonic() > deadline):
                raise BudgetExceeded(
                    f"downloading wheel {filename} timed out",
                    package=wheel.name,
                    reason="timeout",
                ) from exc
            raise DependencyError(
                f"wheel download failed for {filename}: {exc}",
                package=wheel.name,
                reason="wheel-fetch-failed",
            ) from exc
        finally:
            if fd != -1:
                with contextlib.suppress(OSError):
                    os.close(fd)
            if tmp_path is not None:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_path)


class _CacheLock:
    """Advisory per-key lock backed by an ``O_CREAT|O_EXCL`` lock file.

    A held lock refreshes its file mtime from a daemon heartbeat thread so a
    long build does not look stale.  Stale locks are broken with an atomic
    rename; a lock owned by a live process on the same host is never broken.
    """

    def __init__(self, path: str, *, time_fn: TimeFn, stale_seconds: float) -> None:
        self._path = path
        self._time_fn = time_fn
        self._stale_seconds = stale_seconds
        self._token = uuid.uuid4().hex
        self._held = False
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._heartbeat_interval = max(0.05, min(stale_seconds / 4.0, 30.0))

    def _payload(self) -> bytes:
        data = {
            "pid": os.getpid(),
            "host": _hostname(),
            "time": self._time_fn(),
            "token": self._token,
        }
        return json.dumps(data, separators=(",", ":")).encode("utf-8")

    def _mtime_is_fresh(self) -> bool:
        try:
            mtime = os.stat(self._path).st_mtime
        except OSError:
            return False
        age = self._time_fn() - mtime
        return 0.0 <= age <= self._stale_seconds

    def _raw_is_stale(self, raw: bytes) -> bool:
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, TypeError, UnicodeDecodeError):
            data = None
        if isinstance(data, dict):
            timestamp = data.get("time")
            if (
                isinstance(timestamp, (int, float))
                and not isinstance(timestamp, bool)
                and math.isfinite(float(timestamp))
            ):
                if (self._time_fn() - float(timestamp)) <= self._stale_seconds:
                    return False
                if self._mtime_is_fresh():
                    return False
                host = data.get("host")
                pid = data.get("pid")
                if (
                    isinstance(host, str)
                    and host == _hostname()
                    and isinstance(pid, int)
                    and not isinstance(pid, bool)
                ):
                    alive = _pid_is_alive(pid)
                    if alive is True:
                        return False
                    if alive is False:
                        return True
                return True
        try:
            mtime = os.stat(self._path).st_mtime
        except OSError:
            return False
        return (self._time_fn() - mtime) > self._stale_seconds

    def _break_stale(self, raw: bytes) -> bool:
        tombstone = f"{self._path}.stale-{os.getpid()}-{uuid.uuid4().hex}"
        try:
            os.rename(self._path, tombstone)
        except FileNotFoundError:
            return True
        except OSError:
            return False
        try:
            moved = _read_bytes(tombstone)
        except OSError:
            moved = None
        if moved == raw:
            with contextlib.suppress(OSError):
                os.unlink(tombstone)
            return True
        try:
            if not os.path.lexists(self._path):
                os.rename(tombstone, self._path)
                return False
        except OSError:
            pass
        with contextlib.suppress(OSError):
            os.unlink(tombstone)
        return False

    def is_stale(self) -> bool:
        """Return whether the lock file currently at ``path`` looks stale."""
        try:
            raw = _read_bytes(self._path)
        except OSError:
            return False
        return self._raw_is_stale(raw)

    def break_stale(self) -> bool:
        """Atomically break a stale lock file if it is still stale."""
        try:
            raw = _read_bytes(self._path)
        except OSError:
            return False
        if not self._raw_is_stale(raw):
            return False
        return self._break_stale(raw)

    def _start_heartbeat(self) -> None:
        thread = threading.Thread(
            target=self._heartbeat,
            name=f"codecell-lock-{self._token[:8]}",
            daemon=True,
        )
        self._thread = thread
        thread.start()

    def _heartbeat(self) -> None:
        while not self._stop.wait(self._heartbeat_interval):
            try:
                data = json.loads(_read_bytes(self._path).decode("utf-8"))
                if not isinstance(data, dict) or data.get("token") != self._token:
                    return
                os.utime(self._path, None)
            except (OSError, ValueError, UnicodeDecodeError):
                return

    def acquire(self, wait_timeout: float) -> bool:
        """Acquire the lock, waiting up to *wait_timeout* real seconds."""
        deadline = time.monotonic() + max(0.0, wait_timeout)
        while True:
            try:
                fd = os.open(self._path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                try:
                    raw = _read_bytes(self._path)
                except FileNotFoundError:
                    continue
                except OSError:
                    raw = b""
                if self._raw_is_stale(raw):
                    if self._break_stale(raw):
                        continue
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return False
                    time.sleep(min(_LOCK_POLL_SECONDS, remaining))
                    continue
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                time.sleep(min(_LOCK_POLL_SECONDS, remaining))
                continue
            except OSError as exc:
                raise DependencyError(
                    f"cannot create cache lock {self._path}: {exc}",
                    reason="cache-lock-error",
                ) from exc
            ok = False
            try:
                if os.name == "posix":
                    os.fchmod(fd, 0o600)
                os.write(fd, self._payload())
                ok = True
            except OSError as exc:
                raise DependencyError(
                    f"cannot write cache lock {self._path}: {exc}",
                    reason="cache-lock-error",
                ) from exc
            finally:
                os.close(fd)
                if not ok:
                    with contextlib.suppress(OSError):
                        os.unlink(self._path)
            self._held = True
            self._start_heartbeat()
            return True

    def release(self) -> None:
        if not self._held:
            return
        self._held = False
        self._stop.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=1.0)
        try:
            data = json.loads(_read_bytes(self._path).decode("utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            return
        if not isinstance(data, dict) or data.get("token") != self._token:
            return
        with contextlib.suppress(OSError):
            os.unlink(self._path)


def _read_bytes(path: str) -> bytes:
    with open(path, "rb") as handle:
        return handle.read()


_CACHE_LAYOUT_DIRS = (_ENVS_DIR, _TMP_DIR, _LOCKS_DIR, _MANIFESTS_DIR)


def _prepare_root(root: str) -> None:
    """Create and validate the cache root and its fixed subdirectories.

    This uses the same shared ``check_cache_root``/``secure_mkdir`` policy as
    manifest-index writes: the root and every existing layout directory
    (``envs/``, ``tmp/``, ``locks/``, ``manifests/``) must be real directories
    owned by the current euid and not group- or world-writable, and on POSIX
    the same rules apply to every ancestor below the user's home boundary.
    Existing layout directories are validated before anything is created, so a
    symlinked ``manifests/`` is refused without touching its target or
    leaving new sibling directories behind.
    """
    for name in _CACHE_LAYOUT_DIRS:
        path = os.path.join(root, name)
        if os.path.lexists(path):
            check_cache_root(path)
    try:
        secure_mkdir(root)
        for name in _CACHE_LAYOUT_DIRS:
            secure_mkdir(os.path.join(root, name))
    except ValueError as exc:
        raise DependencyError(
            f"invalid cache root {root}: {exc}", reason="cache-root-invalid"
        ) from exc


def _interpreter_relpath() -> str:
    if sys.platform.startswith("win"):
        return "venv/Scripts/python.exe"
    return "venv/bin/python"


def _wheel_digests(resolved: ResolvedSet) -> str:
    digest = hashlib.sha256()
    for wheel in sorted(resolved.wheels, key=lambda w: (w.name, w.version, w.filename)):
        value = wheel.sha256 if isinstance(wheel.sha256, str) else ""
        digest.update(f"{wheel.name}=={wheel.version}|{wheel.filename}|{value}\n".encode())
    return digest.hexdigest()


def _normalise_platform_tag(value: str) -> str:
    return value.replace("-", "_").lower()


def _pip_version() -> str:
    try:
        import importlib.metadata

        return importlib.metadata.version("pip")
    except Exception:  # noqa: BLE001 - metadata is best-effort
        try:
            import ensurepip

            return str(ensurepip.version())
        except Exception:  # noqa: BLE001 - ensurepip can be unavailable
            return "unknown"


def _runtime_facts() -> dict[str, object]:
    """Return interpreter facts that affect wheel selection and cache layout."""
    implementation = sys.implementation.name.lower()
    return {
        "implementation": implementation,
        "python": platform.python_version(),
        "platform": _normalise_platform_tag(sysconfig.get_platform()),
        "abi": str(sysconfig.get_config_var("SOABI") or sys.implementation.cache_tag or ""),
        "libc": " ".join(part for part in platform.libc_ver() if part),
        "free_threaded": (
            bool(_deps_manifest_module._detect_free_threaded())
            if implementation == "cpython"
            else False
        ),
        "pypy_abi": (_deps_manifest_module._detect_pypy_abi() if implementation == "pypy" else ""),
    }


def _runtime_key_inputs() -> dict[str, object]:
    """Return cache-key facts read from the running interpreter."""
    inputs: dict[str, object] = {"format_version": _KEY_FORMAT_VERSION}
    inputs.update(_runtime_facts())
    inputs["pip_version"] = _pip_version()
    return inputs


def _wheel_facts_compatible(parsed: object, facts: Mapping[str, object]) -> bool:
    """Reject wheel tags that contradict ABI, libc, or free-threaded facts."""
    tags = getattr(parsed, "tags", ())
    free_threaded = bool(facts.get("free_threaded", False))
    libc = str(facts.get("libc", "")).lower()
    implementation = str(facts.get("implementation", "")).lower()
    abi_fact = str(facts.get("abi", "")).lower()
    pypy_abi = str(facts.get("pypy_abi", "")).lower()
    for _py_tag, abi_tag, platform_tag in tags:
        if platform_tag != "any":
            if libc.startswith("musl") and platform_tag.startswith("manylinux"):
                continue
            if libc.startswith("glibc") and platform_tag.startswith("musllinux"):
                continue
        if abi_tag.endswith("t") and abi_tag.startswith("cp") and not free_threaded:
            continue
        if (
            free_threaded
            and abi_tag.startswith("cp")
            and not abi_tag.endswith("t")
            and abi_tag != "abi3"
            and abi_tag[2:].isdigit()
        ):
            continue
        if pypy_abi and abi_tag.startswith("pypy") and abi_tag != pypy_abi:
            continue
        if (
            abi_tag != "none"
            and abi_fact
            and implementation == "cpython"
            and abi_tag.startswith("cp")
            and not abi_tag.endswith("t")
            and "t" in abi_fact
        ):
            continue
        return True
    return False


def _resolved_matches_runtime(resolved: ResolvedSet) -> bool:
    facts = _runtime_key_inputs()
    implementation = str(facts.get("implementation", "")).lower()
    if resolved.implementation.lower() != implementation:
        return False
    pieces = resolved.python.split(".")
    runtime_python = str(facts.get("python", "")).split(".")
    if (
        len(pieces) < 2
        or len(runtime_python) < 2
        or any(not part.isdigit() for part in pieces[:2])
        or any(not part.isdigit() for part in runtime_python[:2])
        or (int(pieces[0]), int(pieces[1]))
        != (
            int(runtime_python[0]),
            int(runtime_python[1]),
        )
    ):
        return False
    if _normalise_platform_tag(resolved.platform) != _normalise_platform_tag(
        str(facts.get("platform", ""))
    ):
        return False
    if not resolved.wheels:
        return True
    try:
        info = _deps_manifest_module._current_interpreter_info()
        supported = _deps_manifest_module._supported_tags(info)
    except Exception:  # noqa: BLE001 - interpreter facts are best-effort here
        return False
    ranks = {tag: rank for rank, tag in enumerate(supported)}
    for wheel in resolved.wheels:
        parsed = _deps_manifest_module._parse_wheel_filename(wheel.filename)
        if parsed is None:
            return False
        if _deps_manifest_module._wheel_rank(parsed, ranks) is None:
            return False
        if not _wheel_facts_compatible(parsed, facts):
            return False
    return True


def _key_inputs(resolved: ResolvedSet) -> dict[str, object]:
    if not _resolved_matches_runtime(resolved):
        raise DependencyError(
            "resolved wheel set does not match the running interpreter "
            f"({resolved.implementation} {resolved.python} {resolved.platform})",
            reason="interpreter-mismatch",
        )
    inputs = _runtime_key_inputs()
    inputs["spec_hash"] = resolved.spec_hash()
    inputs["wheel_digests"] = _wheel_digests(resolved)
    return inputs


def _validate_wheel_digest(wheel: ResolvedWheel) -> str:
    digest = wheel.sha256
    if digest is None or digest == "":
        raise DependencyError(
            f"wheel {wheel.filename} has no sha256 digest",
            package=wheel.name,
            reason="no_digest",
        )
    if (
        not isinstance(digest, str)
        or len(digest) != 64
        or any(ch not in "0123456789abcdef" for ch in digest)
    ):
        raise DependencyError(
            f"wheel {wheel.filename} has a malformed sha256 digest {digest!r}",
            package=wheel.name,
            reason="bad_digest",
        )
    return digest


def _validate_wheelhouse(path: str) -> None:
    if not path or not os.path.lexists(path):
        return
    if os.path.islink(path):
        raise DependencyError(
            f"wheelhouse must not be a symlink: {path}", reason="wheelhouse-invalid"
        )
    try:
        info = os.stat(path)
    except OSError as exc:
        raise DependencyError(
            f"cannot stat wheelhouse {path}: {exc}", reason="wheelhouse-invalid"
        ) from exc
    if not stat.S_ISDIR(info.st_mode):
        raise DependencyError(
            f"wheelhouse is not a directory: {path}", reason="wheelhouse-invalid"
        )
    if os.name == "posix":
        euid = os.geteuid()
        if info.st_uid != euid:
            raise DependencyError(
                f"wheelhouse {path} is owned by uid {info.st_uid}, not {euid}",
                reason="wheelhouse-owner",
            )
        if info.st_mode & 0o022:
            raise DependencyError(
                f"wheelhouse {path} is group- or world-writable",
                reason="wheelhouse-permissions",
            )


def _cache_key_hash(inputs: Mapping[str, object]) -> str:
    blob = json.dumps(inputs, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )
    return hashlib.sha256(blob).hexdigest()


def _cache_key(inputs: Mapping[str, object]) -> str:
    return _cache_key_hash(inputs)[:_CACHE_KEY_HEX]


def _building_marker_path(entry_dir: str) -> str:
    return os.path.join(entry_dir, _BUILDING_MARKER)


def _is_building(entry_dir: str) -> bool:
    return os.path.lexists(_building_marker_path(entry_dir))


def _building_age(entry_dir: str, now: float) -> float | None:
    path = _building_marker_path(entry_dir)
    try:
        info = os.lstat(path)
    except OSError:
        return None
    stamp: float | None = None
    if stat.S_ISREG(info.st_mode):
        try:
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)
            value = data.get("time") if isinstance(data, dict) else None
            if (
                isinstance(value, (int, float))
                and not isinstance(value, bool)
                and math.isfinite(float(value))
            ):
                stamp = float(value)
        except (OSError, ValueError):
            stamp = None
    if stamp is None:
        stamp = info.st_mtime
    return now - stamp


def _read_manifest(entry_dir: str) -> dict[str, Any] | None:
    """Read the canonical entry manifest; ``None`` while building or invalid."""
    if _is_building(entry_dir):
        return None
    try:
        return read_entry_manifest(entry_dir)
    except IntegrityError:
        return None


def _manifest_matches_key(
    manifest: Mapping[str, Any] | None, dir_name: str, full_key: str | None = None
) -> bool:
    if manifest is None:
        return False
    inputs = manifest.get("key_inputs")
    key = manifest.get("key")
    if not isinstance(inputs, Mapping) or not isinstance(key, str):
        return False
    computed_full = _cache_key_hash(inputs)
    if computed_full[:_CACHE_KEY_HEX] != dir_name or computed_full != key:
        return False
    return full_key is None or key == full_key


def _write_manifest(entry_dir: str, data: Mapping[str, Any]) -> None:
    """Atomically rewrite a canonical manifest dict.

    Used after ``write_entry_manifest`` to stamp ``created``/``last_used`` with
    the injected cache clock.  The manifest shape comes from the canonical
    writer and strict reader; this helper only replaces the file atomically.
    """
    payload = json.dumps(data, sort_keys=True, indent=1, allow_nan=False).encode("utf-8") + b"\n"
    tmp_path = ""
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=".manifest-", suffix=".tmp", dir=entry_dir)
    except OSError as exc:
        raise DependencyError(
            f"cannot create manifest temp file in {entry_dir}: {exc}",
            reason="manifest-write-failed",
        ) from exc
    try:
        with os.fdopen(fd, "wb") as handle:
            if os.name == "posix":
                os.fchmod(handle.fileno(), 0o600)
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, os.path.join(entry_dir, ENTRY_MANIFEST_NAME))
    except OSError as exc:
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
        raise DependencyError(
            f"cannot replace manifest in {entry_dir}: {exc}",
            reason="manifest-write-failed",
        ) from exc
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
        raise


def _write_timestamp(path: str, value: float) -> None:
    directory = os.path.dirname(path)
    tmp_path = ""
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=".sweep-", suffix=".tmp", dir=directory)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            if os.name == "posix":
                os.fchmod(handle.fileno(), 0o600)
            handle.write(f"{value!r}\n")
        os.replace(tmp_path, path)
    except OSError as exc:
        if tmp_path:
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)
        warnings.warn(
            f"cannot update sweep timestamp {path}: {exc}",
            RuntimeWarning,
            stacklevel=2,
        )


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(_HASH_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


_RMTREE_ATTEMPTS = 5
_RMTREE_DELAY_SECONDS = 0.05


def _on_rm_error(func: Callable[..., Any], path: str, _exc: Any) -> None:
    with contextlib.suppress(OSError):
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    func(path)


def _rmtree(path: str) -> None:
    """Remove a tree, retrying transient Windows file locks.

    Create-process helpers and antivirus scanners can hold freshly written
    files briefly on Windows, so a single ``shutil.rmtree`` pass may fail
    with ``PermissionError`` even after read-only bits are cleared.
    """
    last_error: OSError | None = None
    for attempt in range(_RMTREE_ATTEMPTS):
        try:
            if sys.version_info >= (3, 12):
                shutil.rmtree(path, onexc=_on_rm_error)
            else:
                shutil.rmtree(path, onerror=_on_rm_error)
            return
        except FileNotFoundError:
            return
        except OSError as exc:
            last_error = exc
            if attempt + 1 < _RMTREE_ATTEMPTS:
                time.sleep(_RMTREE_DELAY_SECONDS * (attempt + 1))
    if last_error is not None:
        raise last_error


def _remove_entry(path: str) -> bool:
    """Remove *path*; return False when it was already gone.

    Raises:
        DependencyError: The removal failed.
    """
    try:
        if os.path.islink(path) or os.path.isfile(path):
            try:
                os.unlink(path)
            except FileNotFoundError:
                return False
            return True
        if not os.path.lexists(path):
            return False
        _rmtree(path)
        return True
    except OSError as exc:
        raise DependencyError(
            f"cannot remove cache path {path}: {exc}",
            reason="cache-remove-failed",
        ) from exc


def _dir_size(root: str) -> int:
    total = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [
            name for name in dirnames if not os.path.islink(os.path.join(dirpath, name))
        ]
        for name in filenames:
            with contextlib.suppress(OSError):
                total += os.lstat(os.path.join(dirpath, name)).st_size
    return total


def _wheel_unpacked_size(path: str) -> int:
    try:
        with zipfile.ZipFile(path) as archive:
            return sum(info.file_size for info in archive.infolist() if not info.is_dir())
    except (zipfile.BadZipFile, OSError) as exc:
        raise DependencyError(
            f"invalid wheel archive {os.path.basename(path)}: {exc}",
            reason="invalid-wheel",
        ) from exc


def _zip_member_parts(name: str) -> list[str]:
    if not name or "\\" in name or "\x00" in name:
        raise DependencyError(f"unsafe path in wheel: {name!r}", reason="unsafe-wheel")
    if name.startswith("/") or (len(name) >= 2 and name[1] == ":"):
        raise DependencyError(f"unsafe path in wheel: {name!r}", reason="unsafe-wheel")
    parts = [part for part in name.split("/") if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        raise DependencyError(f"unsafe path in wheel: {name!r}", reason="unsafe-wheel")
    return parts


def _check_member_mode(info: zipfile.ZipInfo) -> None:
    mode = (info.external_attr >> 16) & 0xFFFF
    kind = stat.S_IFMT(mode)
    if kind not in (0, stat.S_IFREG, stat.S_IFDIR):
        raise DependencyError(
            f"unsafe special file in wheel: {info.filename!r}", reason="unsafe-wheel"
        )


def _member_target(
    parts: Sequence[str],
    *,
    purelib: str,
    platlib: str,
    default_base: str,
    scripts_dir: str,
    venv_dir: str,
) -> tuple[str, bool]:
    if parts[0].endswith(".data") and len(parts) >= 3:
        scheme = parts[1]
        rest = parts[2:]
        bases = {
            "purelib": purelib,
            "platlib": platlib,
            "scripts": scripts_dir,
            "data": venv_dir,
            "headers": os.path.join(venv_dir, "include"),
        }
        base = bases.get(scheme)
        if base is None:
            raise DependencyError(
                f"unsupported wheel data scheme {scheme!r}", reason="unsafe-wheel"
            )
        return os.path.join(base, *rest), scheme == "scripts"
    return os.path.join(default_base, *parts), False


def _ensure_within(base: str, target: str) -> None:
    base_real = os.path.realpath(base)
    target_real = os.path.realpath(target)
    try:
        inside = os.path.commonpath([base_real, target_real]) == base_real
    except ValueError:
        inside = False
    if not inside:
        raise DependencyError(
            f"wheel entry escapes the virtual environment: {target}", reason="unsafe-wheel"
        )


def _check_wheel_target_name(venv_dir: str, target: str) -> None:
    rel = os.path.relpath(target, venv_dir)
    parts = rel.split(os.sep)
    if not parts or parts[0] == os.pardir or "" in parts:
        raise DependencyError(f"unsafe wheel target: {target}", reason="unsafe-wheel")
    if len(parts) == 1 and parts[0].lower() == "pyvenv.cfg":
        raise DependencyError(
            f"wheel entry collides with pyvenv.cfg: {target}", reason="unsafe-wheel"
        )
    if (
        len(parts) >= 2
        and parts[0].lower() in ("bin", "scripts")
        and parts[1].lower().startswith("python")
    ):
        raise DependencyError(
            f"wheel entry collides with the interpreter: {target}", reason="unsafe-wheel"
        )


def _make_parent_dirs(venv_dir: str, target: str) -> None:
    rel_parent = os.path.dirname(os.path.relpath(target, venv_dir))
    current = venv_dir
    if rel_parent not in ("", "."):
        for part in rel_parent.split(os.sep):
            if part in ("", ".", ".."):
                raise DependencyError(
                    f"unsafe path in wheel target: {target}", reason="unsafe-wheel"
                )
            current = os.path.join(current, part)
            try:
                st = os.lstat(current)
            except FileNotFoundError:
                try:
                    os.mkdir(current, 0o755)
                except FileExistsError:
                    pass
                except OSError as exc:
                    raise DependencyError(
                        f"cannot create wheel target directory {current}: {exc}",
                        reason="unsafe-wheel",
                    ) from exc
                try:
                    st = os.lstat(current)
                except OSError as exc:
                    raise DependencyError(
                        f"cannot inspect wheel target directory {current}: {exc}",
                        reason="unsafe-wheel",
                    ) from exc
            except OSError as exc:
                raise DependencyError(
                    f"cannot inspect wheel target directory {current}: {exc}",
                    reason="unsafe-wheel",
                ) from exc
            if stat.S_ISLNK(st.st_mode):
                raise DependencyError(
                    f"refusing to write through symlink in venv: {current}",
                    reason="unsafe-wheel",
                )
            if not stat.S_ISDIR(st.st_mode):
                raise DependencyError(
                    f"wheel target parent is not a directory: {current}",
                    reason="unsafe-wheel",
                )
    base_real = os.path.realpath(venv_dir)
    parent_real = os.path.realpath(os.path.dirname(target))
    try:
        inside = os.path.commonpath([base_real, parent_real]) == base_real
    except ValueError:
        inside = False
    if not inside:
        raise DependencyError(
            f"wheel entry escapes the virtual environment: {target}", reason="unsafe-wheel"
        )


def _open_new_file(path: str, mode: int = 0o644) -> int:
    try:
        os.lstat(path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise DependencyError(
            f"cannot inspect wheel target {path}: {exc}", reason="unsafe-wheel"
        ) from exc
    else:
        raise DependencyError(
            f"refusing to overwrite existing path in venv: {path}", reason="unsafe-wheel"
        )
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if os.name == "posix":
        flags |= getattr(os, "O_NOFOLLOW", 0)
    else:
        flags |= getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags, mode)
    except FileExistsError as exc:
        raise DependencyError(
            f"refusing to overwrite existing path in venv: {path}", reason="unsafe-wheel"
        ) from exc
    except OSError as exc:
        raise DependencyError(f"cannot create {path}: {exc}", reason="unsafe-wheel") from exc
    if os.name == "posix":
        with contextlib.suppress(OSError):
            os.fchmod(fd, mode)
    return fd


def _check_compression_ratio(info: zipfile.ZipInfo, max_ratio: float) -> None:
    if info.file_size <= 0:
        return
    if info.compress_size <= 0 or (info.file_size / info.compress_size) > max_ratio:
        raise DependencyError(
            f"wheel member {info.filename!r} exceeds the compression ratio limit",
            reason="compression-ratio",
        )


def _rewrite_script_shebang(path: str, interpreter: str) -> None:
    try:
        with open(path, "rb") as handle:
            first = handle.readline(1024)
    except OSError:
        return
    if first.rstrip(b"\r\n") != b"#!python":
        return
    tmp_path = f"{path}.codecell-tmp-{uuid.uuid4().hex}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if os.name == "posix":
        flags |= getattr(os, "O_NOFOLLOW", 0)
    else:
        flags |= getattr(os, "O_BINARY", 0)
    out_fd = -1
    try:
        out_fd = os.open(tmp_path, flags, 0o755)
        if os.name == "posix":
            with contextlib.suppress(OSError):
                os.fchmod(out_fd, 0o755)
        with os.fdopen(out_fd, "wb") as dest:
            out_fd = -1
            dest.write(b"#!" + os.fsencode(interpreter) + b"\n")
            with open(path, "rb") as source:
                source.readline()
                shutil.copyfileobj(source, dest, _HASH_CHUNK)
        os.replace(tmp_path, path)
    except OSError as exc:
        if out_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(out_fd)
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
        raise DependencyError(
            f"cannot rewrite script shebang {path}: {exc}",
            reason="script-rewrite-failed",
        ) from exc
    except BaseException:
        if out_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(out_fd)
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
        raise


def _parse_entry_points(text: str) -> list[tuple[str, str]]:
    section = ""
    scripts: list[tuple[str, str]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            continue
        if section != "console_scripts":
            continue
        name, sep, target = line.partition("=")
        if not sep:
            continue
        name = name.strip()
        target = target.split("[", 1)[0].strip()
        if name and target:
            scripts.append((name, target))
    return scripts


def _console_script_body(spec: str) -> str:
    if ":" not in spec:
        raise DependencyError(f"invalid console_scripts entry {spec!r}", reason="unsafe-wheel")
    module_name, _, attr = spec.partition(":")
    module_name = module_name.strip()
    attr = attr.strip()
    module_parts = module_name.split(".")
    attr_parts = attr.split(".")
    if (
        not module_name
        or not attr
        or any(not part.isidentifier() for part in [*module_parts, *attr_parts])
    ):
        raise DependencyError(f"invalid console_scripts entry {spec!r}", reason="unsafe-wheel")
    call = ".".join(attr_parts)
    return (
        "import re\n"
        "import sys\n"
        f"from {module_name} import {attr_parts[0]}\n"
        "if __name__ == '__main__':\n"
        "    sys.argv[0] = re.sub(r'(-script\\.pyw?|\\.exe)?$', '', sys.argv[0])\n"
        f"    sys.exit({call}())\n"
    )


def _platform_tag_compatible(tag: str) -> bool:
    if tag == "any":
        return True
    current = _normalise_platform_tag(sysconfig.get_platform())
    if tag == current:
        return True
    if sys.platform.startswith("linux") and "_" in current:
        arch = current.split("_", 1)[1]
        if (
            arch
            and tag.endswith("_" + arch)
            and tag.startswith(("manylinux", "musllinux", "linux"))
        ):
            return True
    if sys.platform == "darwin":
        machine = platform.machine().lower()
        if machine and tag.startswith("macosx_") and tag.endswith("_" + machine):
            return True
    return False


def _cpython_abi3_python_tag(py_tag: str, major: int, minor: int) -> bool:
    prefix = f"cp{major}"
    if not py_tag.startswith(prefix):
        return False
    suffix = py_tag[len(prefix) :]
    return suffix.isdigit() and len(suffix) in (1, 2) and int(suffix) <= minor


def _wheel_tag_compatible(tag: str) -> bool:
    parts = tag.strip().lower().split("-")
    if len(parts) != 3 or any(not part for part in parts):
        return False
    py_tag, abi_tag, platform_tag = parts
    if not _platform_tag_compatible(platform_tag):
        return False
    implementation = sys.implementation.name.lower()
    major, minor = sys.version_info[:2]
    cp_tag = f"cp{major}{minor}"
    if abi_tag == "abi3":
        return implementation == "cpython" and _cpython_abi3_python_tag(py_tag, major, minor)
    if abi_tag != "none" and not (implementation == "cpython" and abi_tag == cp_tag):
        return False
    return py_tag in (f"py{major}", f"py{major}{minor}", cp_tag)


def _parse_wheel_metadata(data: bytes) -> bool:
    """Parse WHEEL metadata; return ``Root-Is-Purelib`` or reject the wheel."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DependencyError("wheel WHEEL metadata is not UTF-8", reason="invalid-wheel") from exc
    root_is_purelib: bool | None = None
    tags: list[str] = []
    for line in text.splitlines():
        if not line.strip():
            break
        if line[0] in (" ", "\t"):
            continue
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key = key.strip().lower()
        value = value.strip()
        if key == "wheel-version":
            if not value.startswith("1."):
                raise DependencyError(
                    f"unsupported wheel metadata version {value!r}", reason="invalid-wheel"
                )
        elif key == "root-is-purelib":
            lowered = value.lower()
            if lowered == "true":
                root_is_purelib = True
            elif lowered == "false":
                root_is_purelib = False
            else:
                raise DependencyError(
                    f"invalid Root-Is-Purelib value {value!r}", reason="invalid-wheel"
                )
        elif key == "tag":
            tags.append(value)
    if root_is_purelib is None or not tags:
        raise DependencyError(
            "wheel WHEEL metadata lacks Root-Is-Purelib or Tag", reason="invalid-wheel"
        )
    if not any(_wheel_tag_compatible(tag) for tag in tags):
        raise DependencyError(
            f"wheel tags {', '.join(tags)} do not match the running interpreter",
            reason="incompatible-wheel",
        )
    return root_is_purelib


def _read_wheel_metadata_member(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    limit = 1024 * 1024
    if info.file_size > limit:
        raise DependencyError(
            f"wheel metadata is too large: {info.filename!r}", reason="invalid-wheel"
        )
    try:
        with archive.open(info) as source:
            data = source.read(limit + 1)
    except (OSError, zipfile.BadZipFile) as exc:
        raise DependencyError(
            f"cannot read wheel metadata {info.filename!r}: {exc}", reason="invalid-wheel"
        ) from exc
    if len(data) > limit:
        raise DependencyError(
            f"wheel metadata is too large: {info.filename!r}", reason="invalid-wheel"
        )
    return data


def _record_entry(root_base: str, path: str) -> tuple[str, str, str]:
    rel = os.path.relpath(path, root_base).replace(os.sep, "/")
    digest = hashlib.sha256()
    size = 0
    try:
        with open(path, "rb") as handle:
            while chunk := handle.read(_HASH_CHUNK):
                digest.update(chunk)
                size += len(chunk)
    except OSError as exc:
        raise DependencyError(
            f"cannot record installed file {path}: {exc}", reason="wheel-install-failed"
        ) from exc
    encoded = base64.urlsafe_b64encode(digest.digest()).rstrip(b"=").decode("ascii")
    return rel, f"sha256={encoded}", str(size)


def _write_installer_and_record(root_base: str, dist_info: str, files: list[str]) -> None:
    installer_path = os.path.join(root_base, dist_info, "INSTALLER")
    fd = _open_new_file(installer_path, 0o644)
    with os.fdopen(fd, "wb") as handle:
        handle.write(f"{_INSTALLER_NAME}\n".encode())
    files.append(installer_path)
    record_path = os.path.join(root_base, dist_info, "RECORD")
    rows = [
        _record_entry(root_base, path)
        for path in sorted(
            files,
            key=lambda item: os.path.relpath(item, root_base).replace(os.sep, "/"),
        )
    ]
    record_rel = os.path.relpath(record_path, root_base).replace(os.sep, "/")
    rows.append((record_rel, "", ""))
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerows(rows)
    fd = _open_new_file(record_path, 0o644)
    with os.fdopen(fd, "wb") as handle:
        handle.write(buffer.getvalue().encode("utf-8"))


def _install_console_scripts(
    venv_dir: str,
    scripts_dir: str,
    interpreter: str,
    dist_infos: Sequence[tuple[str, str, list[str]]],
) -> int:
    written = 0
    claimed: set[str] = set()
    for root_base, dist_info, files in dist_infos:
        ep_path = os.path.join(root_base, dist_info, "entry_points.txt")
        try:
            info = os.lstat(ep_path)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise DependencyError(
                f"cannot inspect entry_points.txt {ep_path}: {exc}", reason="unsafe-wheel"
            ) from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise DependencyError(
                f"entry_points.txt is not a regular file: {ep_path}", reason="unsafe-wheel"
            )
        if info.st_size > 1024 * 1024:
            raise DependencyError(
                f"entry_points.txt is too large: {ep_path}", reason="unsafe-wheel"
            )
        try:
            with open(ep_path, encoding="utf-8") as handle:
                text = handle.read()
        except (OSError, UnicodeDecodeError) as exc:
            raise DependencyError(
                f"invalid entry_points.txt {ep_path}: {exc}", reason="unsafe-wheel"
            ) from exc
        for name, spec in _parse_entry_points(text):
            if not name or name in (".", "..") or any(ch in name for ch in "/\\\x00"):
                raise DependencyError(
                    f"unsafe console script name {name!r}", reason="unsafe-wheel"
                )
            script_name = name if os.name == "posix" else f"{name}.py"
            if script_name in claimed:
                raise DependencyError(
                    f"duplicate console script name {script_name!r}", reason="unsafe-wheel"
                )
            path = os.path.join(scripts_dir, script_name)
            _check_wheel_target_name(venv_dir, path)
            _make_parent_dirs(venv_dir, path)
            _ensure_within(venv_dir, path)
            body = f"#!{interpreter}\n" + _console_script_body(spec)
            mode = 0o755 if os.name == "posix" else 0o644
            fd = _open_new_file(path, mode)
            with os.fdopen(fd, "wb") as handle:
                handle.write(body.encode("utf-8"))
            claimed.add(script_name)
            files.append(path)
            written += 1
    return written


def _hostname() -> str:
    try:
        return socket.gethostname()
    except OSError:
        return ""


def _pid_is_alive(pid: int) -> bool | None:
    """Return True/False when liveness can be checked, or None otherwise."""
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes
        except (ImportError, OSError):
            return None
        win_dll = getattr(ctypes, "WinDLL", None)
        if win_dll is None:
            return None
        try:
            kernel32 = win_dll("kernel32", use_last_error=True)
            open_process = kernel32.OpenProcess
            open_process.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            open_process.restype = wintypes.HANDLE
            get_exit_code_process = kernel32.GetExitCodeProcess
            get_exit_code_process.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(wintypes.DWORD),
            ]
            get_exit_code_process.restype = wintypes.BOOL
            close_handle = kernel32.CloseHandle
            close_handle.argtypes = [wintypes.HANDLE]
            close_handle.restype = wintypes.BOOL
            # PROCESS_QUERY_LIMITED_INFORMATION (Vista+) works for most
            # same-user processes; denied access still proves existence.
            handle = open_process(0x1000, False, pid)
            if not handle:
                return ctypes.get_last_error() == 5  # ERROR_ACCESS_DENIED
            try:
                exit_code = wintypes.DWORD()
                if not get_exit_code_process(handle, ctypes.byref(exit_code)):
                    return None
                return exit_code.value == 259  # STILL_ACTIVE
            finally:
                close_handle(handle)
        except (AttributeError, OSError, ValueError, ctypes.ArgumentError):
            return None
    if os.name != "posix":
        return None
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


class Lease:
    """An active lease on a cached environment entry.

    Returned by :meth:`EnvironmentCache.lease_for`.  Use it as a context
    manager or call :meth:`release` explicitly.  It owns a marker file
    ``<entry>/inuse/<pid>-<token>`` whose mtime is refreshed every
    ``lease_heartbeat`` seconds by a daemon thread while the lease is held.
    """

    def __init__(self, cache: EnvironmentCache, entry_dir: str, interpreter: str) -> None:
        self._cache = cache
        self._entry_dir = entry_dir
        self._interpreter = interpreter
        self._token = uuid.uuid4().hex
        self._marker = os.path.join(entry_dir, _INUSE_DIR, f"{os.getpid()}-{self._token}")
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._attached = False
        self._released = False

    @property
    def interpreter(self) -> str:
        """Absolute path of the leased interpreter."""
        return self._interpreter

    @property
    def entry_dir(self) -> str:
        """Absolute path of the leased cache entry directory."""
        return self._entry_dir

    def __enter__(self) -> Lease:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.release()

    def _attach(self) -> None:
        """Create the marker and start the heartbeat (caller holds the lock).

        On any failure the partially created marker and empty ``inuse/``
        directory are removed before the error propagates, so a failed attach
        leaves no stale lease marker behind.
        """
        if self._attached or self._released:
            return
        inuse = os.path.join(self._entry_dir, _INUSE_DIR)
        fd = -1
        marker_created = False
        try:
            os.makedirs(inuse, mode=0o700, exist_ok=True)
            payload = json.dumps(
                {
                    "pid": os.getpid(),
                    "host": _hostname(),
                    "token": self._token,
                    "created": self._cache._time(),
                },
                separators=(",", ":"),
            ).encode("utf-8")
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            if os.name != "posix":
                flags |= getattr(os, "O_BINARY", 0)
            fd = os.open(self._marker, flags, 0o600)
            marker_created = True
            if os.name == "posix":
                os.fchmod(fd, 0o600)
            os.write(fd, payload)
            os.close(fd)
            fd = -1
            self._attached = True
            thread = threading.Thread(
                target=self._heartbeat,
                name=f"codecell-lease-{self._token[:8]}",
                daemon=True,
            )
            self._thread = thread
            thread.start()
        except BaseException:
            if fd != -1:
                with contextlib.suppress(OSError):
                    os.close(fd)
            if marker_created:
                with contextlib.suppress(OSError):
                    os.unlink(self._marker)
            with contextlib.suppress(OSError):
                os.rmdir(inuse)
            self._attached = False
            self._thread = None
            raise

    def _heartbeat(self) -> None:
        interval = self._cache._lease_heartbeat
        while not self._stop.wait(interval):
            try:
                os.utime(self._marker, None)
            except OSError:
                return

    def release(self) -> None:
        """Stop the heartbeat and remove the marker.  Idempotent."""
        if self._released:
            return
        self._released = True
        self._stop.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            join_timeout = max(1.0, min(self._cache._lease_heartbeat * 2.0, 5.0))
            thread.join(timeout=join_timeout)
        with contextlib.suppress(OSError):
            os.unlink(self._marker)
        with contextlib.suppress(OSError):
            os.rmdir(os.path.join(self._entry_dir, _INUSE_DIR))


class EnvironmentCache:
    """Owns the cache directory and the provisioned environments.

    Constructed once with a frozen :class:`DepsConfig`.  There is no
    method that changes the configuration; ``config`` and ``_config`` are
    read-only properties.

    Keyword-only test seams (all optional; production callers omit them):

    * ``time_fn``: clock used for timestamps, TTLs, leases and sweeps
      (default :func:`time.time`).
    * ``wheel_source``: :class:`WheelSource` replacing the local wheelhouse
      source (ignored in offline mode, which only reads ``wheelhouse``).
    * ``command_runner``: subprocess runner ``(argv, *, timeout, env, cwd)``.
    * ``lock_stale_seconds``, ``lease_heartbeat``,
      ``lease_stale_seconds``: lock/lease timing overrides.
    * ``max_zip_members``, ``max_compression_ratio``: unzip fallback limits.
    """

    def __init__(
        self,
        config: DepsConfig,
        *,
        time_fn: TimeFn = time.time,
        wheel_source: WheelSource | None = None,
        command_runner: CommandRunner | None = None,
        lock_stale_seconds: float = 600.0,
        lease_heartbeat: float = 30.0,
        lease_stale_seconds: float = 180.0,
        max_zip_members: int = 20000,
        max_compression_ratio: float = 200.0,
    ) -> None:
        if not isinstance(config, DepsConfig):
            raise TypeError("config must be a DepsConfig")
        self._config_value = config
        self._time = time_fn
        self._runner: CommandRunner = command_runner or _default_command_runner
        self._lock_stale_seconds = float(lock_stale_seconds)
        self._lease_heartbeat = max(0.001, float(lease_heartbeat))
        self._lease_stale_seconds = float(lease_stale_seconds)
        self._max_zip_members = int(max_zip_members)
        self._max_compression_ratio = float(max_compression_ratio)
        try:
            root = config.cache_dir if config.cache_dir else default_cache_root()
            self._root = os.path.abspath(os.path.expanduser(root))
            _prepare_root(self._root)
            if config.wheelhouse is not None:
                _validate_wheelhouse(config.wheelhouse)
            if config.offline:
                self._wheel_source: WheelSource = _WheelhouseSource(
                    config.wheelhouse, offline=True
                )
            elif wheel_source is not None:
                self._wheel_source = wheel_source
            elif config.wheelhouse is not None:
                self._wheel_source = _WheelhouseSource(config.wheelhouse, offline=False)
            else:
                self._wheel_source = NetworkWheelSource()
            self.sweep(force=True)
        except OSError as exc:
            raise DependencyError(
                f"cannot initialise dependency cache: {exc}",
                reason="cache-init-failed",
            ) from exc

    @property
    def _config(self) -> DepsConfig:
        """Read-only deployment config (property, not a writable attribute)."""
        return self._config_value

    @property
    def config(self) -> DepsConfig:
        """The frozen deployment config passed at construction."""
        return self._config

    @property
    def cache_root(self) -> str:
        """Absolute cache root directory (default or ``config.cache_dir``)."""
        return self._root

    def _envs_dir(self) -> str:
        return os.path.join(self._root, _ENVS_DIR)

    def _locks_dir(self) -> str:
        return os.path.join(self._root, _LOCKS_DIR)

    def _entry_dir(self, key: str) -> str:
        return os.path.join(self._envs_dir(), key)

    def _new_lock(self, key: str) -> _CacheLock:
        return _CacheLock(
            os.path.join(self._locks_dir(), f"{key}.lock"),
            time_fn=self._time,
            stale_seconds=self._lock_stale_seconds,
        )

    def _lock_wait_timeout(self) -> float:
        return max(self._lock_stale_seconds, self._config.budgets.install_timeout + 60.0) + 1.0

    def _build_deadline(self) -> float:
        return time.monotonic() + self._config.budgets.install_timeout

    def _remaining_budget(self, deadline: float, what: str) -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise BudgetExceeded(
                f"dependency provisioning timed out during {what}",
                reason="timeout",
            )
        return remaining

    def _is_expired(self, manifest: Mapping[str, Any], now: float) -> bool:
        created = float(manifest["created"])
        last_used = float(manifest["last_used"])
        return (now - last_used) > self._config.entry_idle_ttl or (
            now - created
        ) > self._config.cache_ttl

    def _lease_marker_is_live(self, marker: str, now: float) -> bool:
        try:
            info = os.lstat(marker)
        except OSError:
            return False
        if not stat.S_ISREG(info.st_mode):
            return False
        age = now - info.st_mtime
        if age <= self._lease_stale_seconds:
            return True
        try:
            data = json.loads(_read_bytes(marker).decode("utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            data = {}
        if not isinstance(data, dict):
            data = {}
        host = data.get("host")
        pid = data.get("pid")
        if (
            isinstance(host, str)
            and host == _hostname()
            and isinstance(pid, int)
            and not isinstance(pid, bool)
        ):
            return _pid_is_alive(pid) is True
        return False

    def _entry_has_live_lease(self, entry_dir: str, now: float) -> bool:
        inuse = os.path.join(entry_dir, _INUSE_DIR)
        try:
            names = os.listdir(inuse)
        except OSError:
            return False
        live = False
        for name in names:
            marker = os.path.join(inuse, name)
            if self._lease_marker_is_live(marker, now):
                live = True
                continue
            if os.path.islink(marker) or os.path.isfile(marker):
                with contextlib.suppress(OSError):
                    os.unlink(marker)
        if not live:
            with contextlib.suppress(OSError):
                os.rmdir(inuse)
        return live

    def _require_offline_wheels(self, resolved: ResolvedSet) -> None:
        wheelhouse = self._config.wheelhouse
        if not wheelhouse or not os.path.isdir(wheelhouse):
            raise OfflineMiss(
                "offline mode: environment is not cached and no local wheelhouse is configured",
                reason="offline-miss",
            )
        missing: list[str] = []
        for wheel in resolved.wheels:
            filename = os.path.basename(wheel.filename)
            if filename != wheel.filename or not os.path.isfile(
                os.path.join(wheelhouse, filename)
            ):
                missing.append(wheel.filename)
        if missing:
            raise OfflineMiss(
                "offline mode: wheel(s) not found in local wheelhouse: " + ", ".join(missing),
                reason="offline-miss",
            )

    def _fetch_wheels(
        self, resolved: ResolvedSet, wheels_dir: str, *, deadline: float
    ) -> list[str]:
        budgets = self._config.budgets
        if len(resolved.wheels) > budgets.max_packages:
            raise BudgetExceeded(
                f"resolved wheel count {len(resolved.wheels)} exceeds max_packages "
                f"{budgets.max_packages}",
                reason="package-count",
            )
        paths: list[str] = []
        total_download = 0
        for wheel in resolved.wheels:
            expected = _validate_wheel_digest(wheel)
            remaining_time = self._remaining_budget(deadline, "wheel fetch")
            remaining_bytes = budgets.max_download_bytes - total_download
            if remaining_bytes < 0:
                raise BudgetExceeded(
                    "wheel download byte budget is exhausted",
                    package=wheel.name,
                    reason="download-size",
                )
            try:
                fetched = self._wheel_source.fetch(
                    wheel,
                    wheels_dir,
                    timeout=remaining_time,
                    max_bytes=remaining_bytes,
                )
            except DependencyError:
                raise
            except (subprocess.TimeoutExpired, TimeoutError) as exc:
                raise BudgetExceeded(
                    f"wheel fetch for {wheel.filename} timed out",
                    package=wheel.name,
                    reason="timeout",
                ) from exc
            except OSError as exc:
                raise DependencyError(
                    f"failed to fetch wheel {wheel.filename}: {exc}",
                    package=wheel.name,
                    reason="wheel-fetch-failed",
                ) from exc
            if not isinstance(fetched, str) or not os.path.isfile(fetched):
                raise DependencyError(
                    f"wheel source did not return a file for {wheel.filename}",
                    package=wheel.name,
                    reason="wheel-fetch-failed",
                )
            try:
                size = os.path.getsize(fetched)
            except OSError as exc:
                raise DependencyError(
                    f"cannot stat fetched wheel {wheel.filename}: {exc}",
                    package=wheel.name,
                    reason="wheel-fetch-failed",
                ) from exc
            if size > remaining_bytes:
                raise BudgetExceeded(
                    f"wheel {wheel.filename} size {size} exceeds remaining "
                    f"max_download_bytes {remaining_bytes}",
                    package=wheel.name,
                    reason="download-size",
                )
            total_download += size
            if total_download > budgets.max_download_bytes:
                raise BudgetExceeded(
                    f"wheel download size {total_download} exceeds max_download_bytes "
                    f"{budgets.max_download_bytes}",
                    package=wheel.name,
                    reason="download-size",
                )
            self._remaining_budget(deadline, "verifying wheel digest")
            actual = _sha256_file(fetched)
            if not hmac.compare_digest(actual, expected):
                raise DependencyError(
                    f"sha256 mismatch for {wheel.filename}: expected {expected}, got {actual}",
                    package=wheel.name,
                    reason="wheel-hash-mismatch",
                )
            paths.append(fetched)
        return paths

    def _run(
        self,
        argv: Sequence[str],
        *,
        deadline: float,
        what: str,
        cwd: str | None,
    ) -> subprocess.CompletedProcess[str]:
        limit = self._remaining_budget(deadline, what)
        try:
            return self._runner(
                list(argv),
                timeout=limit,
                env=_clean_subprocess_env(),
                cwd=cwd,
            )
        except (subprocess.TimeoutExpired, TimeoutError) as exc:
            raise BudgetExceeded(
                f"dependency provisioning timed out during {what}",
                reason="timeout",
            ) from exc

    def _create_venv(self, venv_dir: str, *, deadline: float, cwd: str | None) -> None:
        proc = self._run(
            [sys.executable, "-I", "-m", "venv", venv_dir],
            deadline=deadline,
            what="venv creation",
            cwd=cwd,
        )
        if proc.returncode == 0:
            return
        output = f"{proc.stdout or ''}\n{proc.stderr or ''}"
        lowered = output.lower()
        if (
            "ensurepip" in lowered
            or "python3-venv" in lowered
            or "no module named venv" in lowered
        ):
            raise DependencyError(
                "cannot create a virtual environment with pip: ensurepip is "
                "unavailable; install the python3-venv package (Debian/Ubuntu) and "
                "retry",
                reason="venv-ensurepip-missing",
            )
        raise DependencyError(
            f"venv creation failed (exit {proc.returncode}): {output.strip()[-2000:]}",
            reason="venv-creation-failed",
        )

    def _venv_has_pip(
        self,
        interpreter: str,
        *,
        deadline: float | None = None,
        cwd: str | None = None,
    ) -> bool:
        if deadline is None:
            deadline = self._build_deadline()
        proc = self._run(
            [interpreter, "-I", "-m", "pip", "--version"],
            deadline=deadline,
            what="pip probe",
            cwd=cwd,
        )
        if proc.returncode == 0:
            return True
        output = f"{proc.stdout or ''}\n{proc.stderr or ''}".strip()
        lowered = output.lower()
        if "no module named pip" in lowered or "no module named 'pip'" in lowered:
            return False
        raise DependencyError(
            f"pip probe failed (exit {proc.returncode}): {output[-2000:]}",
            reason="pip-probe-failed",
        )

    def _pip_install(
        self,
        interpreter: str,
        wheels_dir: str,
        wheel_paths: Sequence[str],
        *,
        deadline: float,
        cwd: str | None,
    ) -> None:
        argv = [
            interpreter,
            "-I",
            "-m",
            "pip",
            "--isolated",
            "install",
            "--no-index",
            "--no-deps",
            "--only-binary=:all:",
            "--find-links",
            wheels_dir,
            "--no-cache-dir",
            "--disable-pip-version-check",
            "--no-input",
            *wheel_paths,
        ]
        proc = self._run(argv, deadline=deadline, what="pip install", cwd=cwd)
        if proc.returncode != 0:
            output = f"{proc.stdout or ''}\n{proc.stderr or ''}".strip()[-2000:]
            raise DependencyError(
                f"pip install failed (exit {proc.returncode}): {output}",
                reason="pip-install-failed",
            )

    def _unzip_install(
        self,
        venv_dir: str,
        interpreter: str,
        wheel_paths: Sequence[str],
        *,
        deadline: float | None = None,
        cwd: str | None = None,
    ) -> None:
        """Extract wheels directly (pip-free fallback).

        Wheel tags are checked against the running interpreter, ``Root-Is-Purelib``
        decides purelib versus platlib, and ``INSTALLER``/``RECORD`` are written.
        Extracted ``.pth`` files are processed by Python's ``site`` module at
        interpreter startup, including lines that start with ``import``; wheels in
        this fallback are trusted exactly like pip-installed wheels.
        """
        if deadline is None:
            deadline = self._build_deadline()
        query = (
            "import sysconfig; "
            "print(sysconfig.get_path('purelib')); "
            "print(sysconfig.get_path('platlib')); "
            "print(sysconfig.get_path('scripts'))"
        )
        proc = self._run(
            [interpreter, "-I", "-c", query],
            deadline=deadline,
            what="unzip path query",
            cwd=cwd,
        )
        if proc.returncode != 0:
            raise DependencyError(
                f"cannot locate venv site-packages: {(proc.stderr or '').strip()[-1000:]}",
                reason="unzip-install-failed",
            )
        lines = (proc.stdout or "").splitlines()
        if len(lines) < 3:
            raise DependencyError(
                "cannot locate venv site-packages: unexpected interpreter output",
                reason="unzip-install-failed",
            )
        purelib = lines[0].strip()
        platlib = lines[1].strip()
        scripts_dir = lines[2].strip()
        _ensure_within(venv_dir, purelib)
        _ensure_within(venv_dir, platlib)
        _ensure_within(venv_dir, scripts_dir)
        limit = self._config.budgets.max_unpacked_bytes
        max_members = self._max_zip_members
        max_ratio = self._max_compression_ratio
        total_written = 0
        member_count = 0
        dist_infos: list[tuple[str, str, list[str]]] = []
        for wheel_path in wheel_paths:
            self._remaining_budget(deadline, "unzipping wheels")
            try:
                with zipfile.ZipFile(wheel_path) as archive:
                    validated: list[tuple[zipfile.ZipInfo, list[str]]] = []
                    metadata_candidates: list[tuple[zipfile.ZipInfo, str]] = []
                    for info in archive.infolist():
                        member_count += 1
                        if member_count > max_members:
                            raise BudgetExceeded(
                                f"wheel archive member count {member_count} exceeds "
                                f"max_zip_members {max_members}",
                                reason="member-count",
                            )
                        _check_member_mode(info)
                        parts = _zip_member_parts(info.filename)
                        if info.is_dir():
                            continue
                        _check_compression_ratio(info, max_ratio)
                        validated.append((info, parts))
                        if (
                            len(parts) == 2
                            and parts[0].endswith(".dist-info")
                            and parts[1] == "WHEEL"
                        ):
                            metadata_candidates.append((info, parts[0]))
                    if len(metadata_candidates) != 1:
                        raise DependencyError(
                            f"wheel {os.path.basename(wheel_path)} must contain exactly one "
                            "dist-info WHEEL metadata file",
                            reason="invalid-wheel",
                        )
                    dist_info_names = {
                        parts[0]
                        for _info, parts in validated
                        if len(parts) >= 2 and parts[0].endswith(".dist-info")
                    }
                    wheel_info, dist_info = metadata_candidates[0]
                    if dist_info_names != {dist_info}:
                        raise DependencyError(
                            f"wheel {os.path.basename(wheel_path)} contains multiple "
                            "dist-info directories",
                            reason="invalid-wheel",
                        )
                    metadata = _read_wheel_metadata_member(archive, wheel_info)
                    root_is_purelib = _parse_wheel_metadata(metadata)
                    root_base = purelib if root_is_purelib else platlib
                    _ensure_within(venv_dir, root_base)
                    files: list[str] = []
                    for info, parts in validated:
                        self._remaining_budget(deadline, "unzipping wheels")
                        if (
                            len(parts) == 2
                            and parts[0] == dist_info
                            and parts[1].upper() in ("RECORD", "INSTALLER")
                        ):
                            continue
                        target, executable = _member_target(
                            parts,
                            purelib=purelib,
                            platlib=platlib,
                            default_base=root_base,
                            scripts_dir=scripts_dir,
                            venv_dir=venv_dir,
                        )
                        _check_wheel_target_name(venv_dir, target)
                        _make_parent_dirs(venv_dir, target)
                        _ensure_within(venv_dir, target)
                        mode = 0o755 if executable and os.name == "posix" else 0o644
                        fd = _open_new_file(target, mode)
                        with os.fdopen(fd, "wb") as dest, archive.open(info) as source:
                            while chunk := source.read(_HASH_CHUNK):
                                self._remaining_budget(deadline, "unzipping wheels")
                                total_written += len(chunk)
                                if total_written > limit:
                                    raise BudgetExceeded(
                                        f"unpacked wheel size exceeds max_unpacked_bytes {limit}",
                                        reason="unpacked-size",
                                    )
                                dest.write(chunk)
                        if executable:
                            _rewrite_script_shebang(target, interpreter)
                        files.append(target)
                    dist_infos.append((root_base, dist_info, files))
            except zipfile.BadZipFile as exc:
                raise DependencyError(
                    f"invalid wheel archive {os.path.basename(wheel_path)}",
                    reason="invalid-wheel",
                ) from exc
            except OSError as exc:
                raise DependencyError(
                    f"cannot read wheel archive {os.path.basename(wheel_path)}: {exc}",
                    reason="wheel-install-failed",
                ) from exc
        _install_console_scripts(venv_dir, scripts_dir, interpreter, dist_infos)
        for root_base, dist_info, files in dist_infos:
            self._remaining_budget(deadline, "writing wheel metadata")
            _write_installer_and_record(root_base, dist_info, files)

    def _write_building_marker(self, entry_dir: str) -> None:
        path = _building_marker_path(entry_dir)
        payload = json.dumps(
            {"pid": os.getpid(), "time": self._time()}, separators=(",", ":")
        ).encode("utf-8")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if os.name == "posix":
            flags |= getattr(os, "O_NOFOLLOW", 0)
        else:
            flags |= getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(path, flags, 0o600)
        except OSError as exc:
            raise DependencyError(
                f"cannot create building marker {path}: {exc}",
                reason="building-marker-failed",
            ) from exc
        try:
            if os.name == "posix":
                with contextlib.suppress(OSError):
                    os.fchmod(fd, 0o600)
            os.write(fd, payload)
        except OSError as exc:
            raise DependencyError(
                f"cannot write building marker {path}: {exc}",
                reason="building-marker-failed",
            ) from exc
        finally:
            os.close(fd)

    def _build_and_install(
        self,
        full_key: str,
        short_key: str,
        key_inputs: Mapping[str, object],
        resolved: ResolvedSet,
        entry_dir: str,
        interp_rel: str,
    ) -> None:
        budgets = self._config.budgets
        deadline = self._build_deadline()
        tmp_root = os.path.join(self._root, _TMP_DIR)
        wheels_staging = tempfile.mkdtemp(prefix=f"build-{short_key}-", dir=tmp_root)
        if os.name == "posix":
            with contextlib.suppress(OSError):
                os.chmod(wheels_staging, 0o700)
        entry_started = False
        published = False
        try:
            wheels_dir = os.path.join(wheels_staging, "wheels")
            os.makedirs(wheels_dir, mode=0o700, exist_ok=True)
            wheel_paths = self._fetch_wheels(resolved, wheels_dir, deadline=deadline)
            unpacked = 0
            for wheel_path in wheel_paths:
                self._remaining_budget(deadline, "prechecking wheel sizes")
                unpacked += _wheel_unpacked_size(wheel_path)
                if unpacked > budgets.max_unpacked_bytes:
                    raise BudgetExceeded(
                        f"unpacked wheel size {unpacked} exceeds max_unpacked_bytes "
                        f"{budgets.max_unpacked_bytes}",
                        reason="unpacked-size",
                    )
            os.makedirs(self._envs_dir(), mode=0o700, exist_ok=True)
            if os.path.lexists(entry_dir):
                _remove_entry(entry_dir)
            entry_started = True
            os.makedirs(entry_dir, mode=0o700)
            if os.name == "posix":
                with contextlib.suppress(OSError):
                    os.chmod(entry_dir, 0o700)
            self._write_building_marker(entry_dir)
            venv_dir = os.path.join(entry_dir, _VENV_DIR)
            self._create_venv(venv_dir, deadline=deadline, cwd=wheels_staging)
            interpreter = os.path.join(entry_dir, *interp_rel.split("/"))
            if self._venv_has_pip(interpreter, deadline=deadline, cwd=wheels_staging):
                self._pip_install(
                    interpreter,
                    wheels_dir,
                    wheel_paths,
                    deadline=deadline,
                    cwd=wheels_staging,
                )
            else:
                self._unzip_install(
                    venv_dir,
                    interpreter,
                    wheel_paths,
                    deadline=deadline,
                    cwd=wheels_staging,
                )
            with contextlib.suppress(OSError):
                _rmtree(wheels_dir)
            self._remaining_budget(deadline, "writing entry manifest")
            try:
                os.unlink(_building_marker_path(entry_dir))
            except OSError as exc:
                raise DependencyError(
                    f"cannot publish cache entry {entry_dir}: {exc}",
                    reason="publish-failed",
                ) from exc
            try:
                manifest = write_entry_manifest(
                    entry_dir,
                    key=full_key,
                    extra={
                        "version": _MANIFEST_VERSION,
                        "key_inputs": dict(key_inputs),
                        "interpreter": interp_rel,
                        "wheels": [
                            {
                                "name": wheel.name,
                                "version": wheel.version,
                                "filename": wheel.filename,
                                "sha256": wheel.sha256,
                            }
                            for wheel in resolved.wheels
                        ],
                    },
                )
            except IntegrityError as exc:
                raise DependencyError(
                    f"cannot write manifest in {entry_dir}: {exc}",
                    reason="manifest-write-failed",
                ) from exc
            # The canonical writer stamps wall-clock time; override the
            # timestamps with the injected cache clock so TTL tests using
            # ``time_fn`` stay deterministic.
            now = self._time()
            updated = dict(manifest)
            updated["created"] = now
            updated["last_used"] = now
            _write_manifest(entry_dir, updated)
            published = True
        finally:
            if not published and entry_started:
                with contextlib.suppress(DependencyError):
                    _remove_entry(entry_dir)
            with contextlib.suppress(OSError):
                _rmtree(wheels_staging)

    def _touch(self, entry_dir: str) -> None:
        try:
            touch_entry_manifest(entry_dir, self._time())
        except IntegrityError as exc:
            raise DependencyError(
                f"cannot update manifest in {entry_dir}: {exc}",
                reason="manifest-write-failed",
            ) from exc

    def _ensure_entry(self, resolved: ResolvedSet, *, lease: Lease | None = None) -> str:
        key_inputs = _key_inputs(resolved)
        full_key = _cache_key_hash(key_inputs)
        key = full_key[:_CACHE_KEY_HEX]
        entry_dir = self._entry_dir(key)
        interp_rel = _interpreter_relpath()
        interpreter = os.path.join(entry_dir, *interp_rel.split("/"))
        self.sweep()
        deadline = time.monotonic() + self._lock_wait_timeout()
        while True:
            lock = self._new_lock(key)
            if not lock.acquire(max(0.0, deadline - time.monotonic())):
                raise DependencyError(
                    f"timed out waiting for cache lock for {key}",
                    reason="cache-lock-timeout",
                )
            wait_delay: float | None = None
            try:
                now = self._time()
                building = _is_building(entry_dir)
                if building:
                    age = _building_age(entry_dir, now)
                    if age is not None and age > self._lock_stale_seconds:
                        # Orphaned build: the lock is free and the marker is
                        # older than the lock stale threshold.
                        _remove_entry(entry_dir)
                        building = False
                    else:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise DependencyError(
                                f"timed out waiting for cache entry {key} to finish building",
                                reason="cache-lock-timeout",
                            )
                        wait_delay = min(_LOCK_POLL_SECONDS, remaining)
                if not building:
                    manifest = _read_manifest(entry_dir)
                    leased = self._entry_has_live_lease(entry_dir, now)
                    if (
                        manifest is not None
                        and _manifest_matches_key(manifest, key, full_key)
                        and os.path.isfile(interpreter)
                        and (leased or not self._is_expired(manifest, now))
                    ):
                        verified = True
                        # Active leases add transient inuse/ markers inside the
                        # entry, so exact set verification is only meaningful
                        # without a live lease.  A new lease verified before
                        # Lease._attach() wrote its marker.
                        if not leased:
                            try:
                                verify_cache_entry(entry_dir)
                            except IntegrityError:
                                verified = False
                        if verified:
                            self._touch(entry_dir)
                            if lease is not None:
                                lease._attach()
                            return interpreter
                        # Tampered or inconsistent cached entry: discard it and
                        # fall through to rebuild once.
                        if os.path.lexists(entry_dir):
                            _remove_entry(entry_dir)
                    if leased and os.path.lexists(entry_dir):
                        raise DependencyError(
                            f"cache entry {key} is leased by an active run and cannot be rebuilt",
                            reason="entry-leased",
                        )
                    if os.path.lexists(entry_dir):
                        _remove_entry(entry_dir)
                    if self._config.offline:
                        self._require_offline_wheels(resolved)
                    self._build_and_install(
                        full_key, key, key_inputs, resolved, entry_dir, interp_rel
                    )
                    try:
                        verify_cache_entry(entry_dir)
                    except IntegrityError as exc:
                        with contextlib.suppress(DependencyError):
                            _remove_entry(entry_dir)
                        raise DependencyError(
                            f"cache entry {key} failed integrity verification "
                            f"after rebuild: {exc}",
                            reason="integrity-failed",
                        ) from exc
                    if lease is not None:
                        lease._attach()
                    return interpreter
            finally:
                lock.release()
            if wait_delay is not None:
                time.sleep(wait_delay)

    def interpreter_for(self, resolved: ResolvedSet) -> str:
        """Return the path of a Python interpreter with *resolved* installed.

        Provisions a disposable venv on a cache miss (wheel-only), reuses a
        cached one on a hit.  This method takes no lease: the entry can be
        evicted after the call returns, so use :meth:`lease_for` when user
        code will keep using the interpreter.

        Raises:
            OfflineMiss: Offline mode is on and the environment is not cached.
            BudgetExceeded: A provisioning budget was exceeded.
        """
        return self._ensure_entry(resolved)

    def lease_for(self, resolved: ResolvedSet) -> Lease:
        """Provision or reuse an entry and hold a lease on it.

        Returns a :class:`Lease` context manager whose ``interpreter``
        attribute is the interpreter path.  The lease writes an
        ``<entry>/inuse/<pid>-<token>`` marker and refreshes it from a daemon
        heartbeat thread until the lease exits or :meth:`Lease.release` is
        called.  Sweep, the hit-path expiry rebuild and size-cap eviction skip
        entries with a live lease.

        Raises:
            OfflineMiss: Offline mode is on and the environment is not cached.
            BudgetExceeded: A provisioning budget was exceeded.
        """
        key_inputs = _key_inputs(resolved)
        key = _cache_key(key_inputs)
        entry_dir = self._entry_dir(key)
        interp_rel = _interpreter_relpath()
        interpreter = os.path.join(entry_dir, *interp_rel.split("/"))
        lease = Lease(self, entry_dir, interpreter)
        try:
            self._ensure_entry(resolved, lease=lease)
        except BaseException:
            lease.release()
            raise
        # Enforce the cache size cap promptly after provisioning; the new
        # entry is leased so it is not evicted, other entries are.
        self.sweep(force=True)
        return lease

    def _collect_manifest_index(self, now: float) -> int:
        """Remove expired, malformed, or abandoned manifest-index entries.

        Files larger than :data:`MANIFEST_INDEX_MAX_BYTES`, invalid or deeply
        nested JSON (including ``RecursionError``), and numeric fields with
        ``OverflowError`` or out-of-range values are treated as malformed and
        removed rather than escaping as raw exceptions.
        """
        manifests_dir = os.path.join(self._root, _MANIFESTS_DIR)
        try:
            names = sorted(os.listdir(manifests_dir))
        except OSError:
            return 0
        removed = 0
        for name in names:
            path = os.path.join(manifests_dir, name)
            try:
                info = os.lstat(path)
            except OSError:
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            if name.endswith(".json"):
                data = read_regular_json_file(path, max_bytes=MANIFEST_INDEX_MAX_BYTES)
                expired = True
                if isinstance(data, dict):
                    created = finite_json_number(data.get("created"))
                    last_used = finite_json_number(data.get("last_used"))
                    if created is not None and last_used is not None:
                        expired = (now - last_used) > (self._config.entry_idle_ttl) or (
                            now - created
                        ) > self._config.cache_ttl
                if expired:
                    with contextlib.suppress(OSError):
                        os.unlink(path)
                        removed += 1
            elif name.startswith(".manifest-") and name.endswith(".tmp"):
                if now - info.st_mtime > self._lock_stale_seconds:
                    with contextlib.suppress(OSError):
                        os.unlink(path)
                        removed += 1
        return removed

    def _evict_manifest_index(self, need_bytes: int) -> int:
        """Remove oldest regular manifest-index JSON files until *need_bytes* freed."""
        if need_bytes <= 0:
            return 0
        manifests_dir = os.path.join(self._root, _MANIFESTS_DIR)
        try:
            names = sorted(os.listdir(manifests_dir))
        except OSError:
            return 0
        candidates: list[tuple[float, str, int]] = []
        for name in names:
            if not name.endswith(".json"):
                continue
            path = os.path.join(manifests_dir, name)
            try:
                info = os.lstat(path)
            except OSError:
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            candidates.append((info.st_mtime, name, info.st_size))
        candidates.sort(key=lambda item: (item[0], item[1]))
        removed = 0
        freed = 0
        for _mtime, name, size in candidates:
            if freed >= need_bytes:
                break
            path = os.path.join(manifests_dir, name)
            try:
                os.unlink(path)
            except OSError:
                continue
            removed += 1
            freed += size
        return removed

    def _collect_orphans(self, now: float) -> int:
        removed = 0
        try:
            root_names = sorted(os.listdir(self._root))
        except OSError:
            root_names = []
        for name in root_names:
            if not (name.startswith(".sweep-") and name.endswith(".tmp")):
                continue
            path = os.path.join(self._root, name)
            try:
                info = os.lstat(path)
            except OSError:
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            if now - info.st_mtime <= self._lock_stale_seconds:
                continue
            if _remove_entry(path):
                removed += 1

        tmp_dir = os.path.join(self._root, _TMP_DIR)
        try:
            tmp_names = sorted(os.listdir(tmp_dir))
        except OSError:
            tmp_names = []
        for name in tmp_names:
            if not name.startswith("build-"):
                continue
            path = os.path.join(tmp_dir, name)
            try:
                info = os.lstat(path)
            except OSError:
                continue
            if stat.S_ISLNK(info.st_mode):
                continue
            parts = name.split("-")
            key = (
                parts[1]
                if len(parts) >= 3
                and len(parts[1]) == _CACHE_KEY_HEX
                and all(ch in "0123456789abcdef" for ch in parts[1])
                else None
            )
            lock: _CacheLock | None = None
            if key is not None:
                lock = self._new_lock(key)
                if not lock.acquire(0.0):
                    continue
            try:
                try:
                    info = os.lstat(path)
                except OSError:
                    continue
                if now - info.st_mtime > self._lock_stale_seconds and _remove_entry(path):
                    removed += 1
            finally:
                if lock is not None:
                    lock.release()

        locks_dir = self._locks_dir()
        try:
            lock_names = sorted(os.listdir(locks_dir))
        except OSError:
            lock_names = []
        for name in lock_names:
            if not name.endswith(".lock"):
                continue
            path = os.path.join(locks_dir, name)
            try:
                info = os.lstat(path)
            except OSError:
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            lock = _CacheLock(path, time_fn=self._time, stale_seconds=self._lock_stale_seconds)
            if lock.break_stale():
                removed += 1
        return removed

    def sweep(self, *, force: bool = False) -> int:
        """Evict expired entries and orphan build or lock state; return count removed.

        Args:
            force: Run even if the ``sweep_interval`` throttle has not elapsed.
        """
        now = self._time()
        last_path = os.path.join(self._root, _LAST_SWEEP_FILE)
        if not force:
            try:
                with open(last_path, encoding="utf-8") as handle:
                    last = float(handle.read().strip())
            except (OSError, ValueError):
                last = None
            if (
                last is not None
                and math.isfinite(last)
                and 0.0 <= (now - last) < self._config.sweep_interval
            ):
                return 0
        removed = self._collect_orphans(now)
        removed += self._collect_manifest_index(now)
        envs_dir = self._envs_dir()
        try:
            names = sorted(os.listdir(envs_dir))
        except OSError:
            names = []
        survivors: list[tuple[str, str, int, float, bool]] = []
        busy_paths: list[str] = []
        for name in names:
            entry_dir = os.path.join(envs_dir, name)
            if os.path.islink(entry_dir) or not os.path.isdir(entry_dir):
                continue
            lock = self._new_lock(name)
            if not lock.acquire(0.0):
                busy_paths.append(entry_dir)
                continue
            try:
                if _is_building(entry_dir):
                    age = _building_age(entry_dir, now)
                    if (
                        age is not None
                        and age > self._lock_stale_seconds
                        and _remove_entry(entry_dir)
                    ):
                        removed += 1
                    continue
                manifest = _read_manifest(entry_dir)
                leased = self._entry_has_live_lease(entry_dir, now)
                invalid = not _manifest_matches_key(manifest, name) or (
                    manifest is not None and self._is_expired(manifest, now)
                )
                if not leased and invalid:
                    if _remove_entry(entry_dir):
                        removed += 1
                else:
                    size = _dir_size(entry_dir)
                    last_used = float(manifest["last_used"]) if manifest is not None else 0.0
                    survivors.append((name, entry_dir, size, last_used, leased))
            finally:
                lock.release()
        limit = self._config.cache_max_bytes
        total = sum(item[2] for item in survivors)
        total += sum(_dir_size(path) for path in busy_paths)
        total += _dir_size(os.path.join(self._root, _TMP_DIR))
        total += _dir_size(os.path.join(self._root, _MANIFESTS_DIR))
        if total > limit:
            survivors.sort(key=lambda item: (item[3], item[0]))
            for name, entry_dir, size, _last_used, leased in survivors:
                if total <= limit:
                    break
                if leased:
                    continue
                lock = self._new_lock(name)
                if not lock.acquire(0.0):
                    continue
                try:
                    if os.path.isdir(entry_dir) and not os.path.islink(entry_dir):
                        if self._entry_has_live_lease(entry_dir, self._time()):
                            continue
                        if _remove_entry(entry_dir):
                            removed += 1
                            total -= size
                finally:
                    lock.release()
        if total > limit:
            removed += self._evict_manifest_index(total - limit)
        _write_timestamp(last_path, now)
        return removed
