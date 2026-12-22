"""Sealed configuration and integrity checks for dependency environments (#47).

The module has four parts:

- :func:`load_config` builds the frozen deployment :class:`DepsConfig` from
  constructor arguments and a one-time snapshot of ``CODECELL_*`` variables.
  Arguments win over the environment; unknown keys and invalid values raise
  :class:`ValueError`.  The returned dataclass is frozen and there is no
  setter, so later environment or caller changes are ignored.  ``offline=True``
  takes precedence over ``index_url``; that combination is not an error.
- :func:`check_cache_root` and :func:`secure_mkdir` guard the cache directory.
  On POSIX the root must be owned by the current uid, must not be group- or
  world-writable, and must not be a symlink.  On Windows only the
  symlink/junction check applies; Windows ACLs and ownership are not checked.
- :func:`write_entry_manifest` and :func:`verify_cache_entry` define and check
  the canonical cache-entry manifest.  :func:`write_entry_manifest` is the
  single writer for the canonical format; #45 must call it instead of writing
  ``manifest.json`` itself.
- :func:`verify_codecell_files` compares the installed ``codecell/*.py`` files
  with the wheel ``RECORD`` in ``codecell-*.dist-info``.  It returns ``True``
  when checked, ``False`` when no usable ``RECORD`` is available (editable
  install or source tree), and raises :class:`IntegrityError` on a mismatch.

Canonical cache-entry manifest format
-------------------------------------

``manifest.json`` is a UTF-8 JSON object with these keys:

``created``
    Creation timestamp in Unix seconds (number).
``last_used``
    Last-use timestamp in Unix seconds (number).
``key``
    Cache key string chosen by the cache owner (#45).
``files``
    Object mapping every regular file's entry-relative POSIX path (``/``
    separators) to its lowercase SHA-256 hex digest.  ``__pycache__``
    directories, ``*.pyc`` files, and ``manifest.json`` itself are excluded.

:func:`write_entry_manifest` writes this object atomically (0600 temp file in
the entry directory, fsync, ``os.replace``).  :func:`verify_cache_entry`
re-hashes every listed file, refuses listed files that are missing, refuses
unlisted files in the entry tree (with the same exclusions), and refuses
symlinks that resolve outside the entry.  Each failure raises
:class:`IntegrityError` with ``.reason`` set to one of ``missing``,
``mismatch``, ``unlisted``, ``symlink``, or ``bad_manifest``.

Integrity checks are detection, not prevention.  A same-uid process can still
rewrite a cache entry, or a codecell module and its ``RECORD``, between
verification and use.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import csv
import hashlib
import hmac
import importlib.metadata
import json
import math
import os
import stat
import tempfile
import time
import urllib.parse
from collections.abc import Callable, Mapping
from dataclasses import fields

from ._deps_types import Budgets, DepsConfig, IntegrityError

__all__ = [
    "MANIFEST_NAME",
    "check_cache_root",
    "load_config",
    "secure_mkdir",
    "verify_cache_entry",
    "verify_codecell_files",
    "write_entry_manifest",
]

MANIFEST_NAME = "manifest.json"

_TRUE_WORDS = frozenset({"1", "true", "yes", "on"})
_FALSE_WORDS = frozenset({"0", "false", "no", "off"})
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")

_CONFIG_FIELD_NAMES = frozenset(field.name for field in fields(DepsConfig))
_BUDGET_FIELD_NAMES = (
    "max_packages",
    "max_download_bytes",
    "max_unpacked_bytes",
    "install_timeout",
)

_ENV_NAMES = {
    "cache_dir": "CODECELL_CACHE_DIR",
    "offline": "CODECELL_OFFLINE",
    "index_url": "CODECELL_INDEX_URL",
    "wheelhouse": "CODECELL_WHEELHOUSE",
    "entry_idle_ttl": "CODECELL_ENTRY_IDLE_TTL",
    "cache_ttl": "CODECELL_CACHE_TTL",
    "cache_max_bytes": "CODECELL_CACHE_MAX_BYTES",
    "sweep_interval": "CODECELL_SWEEP_INTERVAL",
}
_BUDGET_ENV_NAMES = {
    "max_packages": "CODECELL_MAX_PACKAGES",
    "max_download_bytes": "CODECELL_MAX_DOWNLOAD_BYTES",
    "max_unpacked_bytes": "CODECELL_MAX_UNPACKED_BYTES",
    "install_timeout": "CODECELL_INSTALL_TIMEOUT",
}


def _env_text(env: Mapping[str, str], name: str) -> str | None:
    """Return the stripped environment value, or ``None`` when the key is absent."""
    raw = env.get(name)
    if raw is None:
        return None
    return raw.strip()


def _parse_env_bool(name: str, text: str) -> bool:
    lowered = text.lower()
    if lowered in _TRUE_WORDS:
        return True
    if lowered in _FALSE_WORDS:
        return False
    raise ValueError(f"{name} must be one of 1/true/yes/on or 0/false/no/off, got {text!r}")


def _coerce_bool(value: object, name: str) -> bool:
    """Accept a bool, or a string parsed with the environment boolean table."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return _parse_env_bool(name, value)
    raise ValueError(f"{name} must be a bool, got {value!r}")


def _parse_env_float(name: str, text: str) -> float:
    try:
        value = float(text)
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive number, got {text!r}") from exc
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be a positive finite number, got {text!r}")
    return value


def _parse_env_int(name: str, text: str) -> int:
    try:
        value = int(text)
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive integer, got {text!r}") from exc
    if value <= 0:
        raise ValueError(f"{name} must be a positive integer, got {text!r}")
    return value


def _coerce_float(value: object, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a positive number, got {value!r}")
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise ValueError(f"{name} must be a positive finite number, got {value!r}")
    return number


def _coerce_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be a positive integer, got {value!r}")
    if value <= 0:
        raise ValueError(f"{name} must be a positive integer, got {value!r}")
    return value


def _resolve_cache_dir(value: object, name: str = "cache_dir") -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a path string, got {value!r}")
    text = value.strip()
    if not text:
        raise ValueError(f"{name} must not be empty")
    expanded = os.path.expanduser(text)
    if not os.path.isabs(expanded):
        raise ValueError(f"{name} must be absolute or expand from '~': {value!r}")
    return os.path.normpath(expanded)


def _validate_index_url(value: object, name: str = "index_url") -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a URL string, got {value!r}")
    text = value.strip()
    if not text:
        raise ValueError(f"{name} must not be empty")
    parts = urllib.parse.urlsplit(text)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"{name} must use https (http only for loopback), got {value!r}")
    host = parts.hostname
    if not host:
        raise ValueError(f"{name} must include a host, got {value!r}")
    try:
        _ = parts.port
    except ValueError as exc:
        raise ValueError(f"{name} has an invalid port: {value!r}") from exc
    if scheme == "http" and host.lower() not in _LOOPBACK_HOSTS:
        raise ValueError(
            f"{name} must use https unless the host is localhost, 127.0.0.1, or ::1: {value!r}"
        )
    return text


def _resolve_wheelhouse(value: object, name: str = "wheelhouse") -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a path string, got {value!r}")
    text = value.strip()
    if not text:
        raise ValueError(f"{name} must not be empty")
    path = os.path.abspath(os.path.expanduser(text))
    if not os.path.isdir(path):
        raise ValueError(f"{name} must be an existing directory: {value!r}")
    return path


def load_config(**overrides: object) -> DepsConfig:
    """Build the frozen deployment config from arguments and ``CODECELL_*`` env.

    The environment is read into a local snapshot once at call time; later
    environment changes are ignored, and the returned :class:`DepsConfig` is
    frozen with no setter.  Explicit keyword arguments win over the
    environment, key by key.  A mapping passed as ``budgets`` is copied
    immediately.  Individual budget fields (``max_packages``,
    ``max_download_bytes``, ``max_unpacked_bytes``, ``install_timeout``) may
    be passed instead of ``budgets``, but not together with it.

    ``offline=True`` with ``index_url`` set is allowed: offline wins.  Offline
    mode with neither a cache directory nor a wheelhouse is also allowed; a
    cache miss fails later.

    Raises:
        ValueError: On an unknown override key, an invalid value, or a
            conflicting setting.
    """
    env = dict(os.environ)
    unknown = set(overrides) - _CONFIG_FIELD_NAMES - set(_BUDGET_FIELD_NAMES)
    if unknown:
        raise ValueError(f"unknown configuration override(s): {', '.join(sorted(unknown))}")
    explicit_budget_fields = set(overrides) & set(_BUDGET_FIELD_NAMES)
    if "budgets" in overrides and explicit_budget_fields:
        raise ValueError(
            "pass either budgets or individual budget fields, not both: "
            f"{', '.join(sorted(explicit_budget_fields))}"
        )

    defaults = DepsConfig()

    def pick_path(
        name: str, validator: Callable[[object, str], str], default: str | None
    ) -> str | None:
        if name in overrides:
            return validator(overrides[name], name)
        env_name = _ENV_NAMES[name]
        text = _env_text(env, env_name)
        if text is not None:
            return validator(text, env_name)
        return default

    def pick_bool(name: str, default: bool) -> bool:
        if name in overrides:
            return _coerce_bool(overrides[name], name)
        env_name = _ENV_NAMES[name]
        text = _env_text(env, env_name)
        if text is not None:
            return _parse_env_bool(env_name, text)
        return default

    def pick_float(name: str, default: float) -> float:
        if name in overrides:
            return _coerce_float(overrides[name], name)
        env_name = _ENV_NAMES[name]
        text = _env_text(env, env_name)
        if text is not None:
            return _parse_env_float(env_name, text)
        return default

    def pick_int(name: str, default: int) -> int:
        if name in overrides:
            return _coerce_int(overrides[name], name)
        env_name = _ENV_NAMES[name]
        text = _env_text(env, env_name)
        if text is not None:
            return _parse_env_int(env_name, text)
        return default

    cache_dir = pick_path("cache_dir", _resolve_cache_dir, defaults.cache_dir)
    offline = pick_bool("offline", defaults.offline)
    index_url = pick_path("index_url", _validate_index_url, defaults.index_url)
    wheelhouse = pick_path("wheelhouse", _resolve_wheelhouse, defaults.wheelhouse)
    entry_idle_ttl = pick_float("entry_idle_ttl", defaults.entry_idle_ttl)
    cache_ttl = pick_float("cache_ttl", defaults.cache_ttl)
    cache_max_bytes = pick_int("cache_max_bytes", defaults.cache_max_bytes)
    sweep_interval = pick_float("sweep_interval", defaults.sweep_interval)

    budget_defaults = Budgets()

    def budget_int(mapping: Mapping[str, object], name: str) -> int:
        if name in mapping:
            return _coerce_int(mapping[name], f"budgets.{name}")
        env_name = _BUDGET_ENV_NAMES[name]
        text = _env_text(env, env_name)
        if text is not None:
            return _parse_env_int(env_name, text)
        return getattr(budget_defaults, name)

    def budget_float(mapping: Mapping[str, object], name: str) -> float:
        if name in mapping:
            return _coerce_float(mapping[name], f"budgets.{name}")
        env_name = _BUDGET_ENV_NAMES[name]
        text = _env_text(env, env_name)
        if text is not None:
            return _parse_env_float(env_name, text)
        return getattr(budget_defaults, name)

    if "budgets" in overrides:
        given = overrides["budgets"]
        if isinstance(given, Budgets):
            max_packages = _coerce_int(given.max_packages, "budgets.max_packages")
            max_download_bytes = _coerce_int(
                given.max_download_bytes, "budgets.max_download_bytes"
            )
            max_unpacked_bytes = _coerce_int(
                given.max_unpacked_bytes, "budgets.max_unpacked_bytes"
            )
            install_timeout = _coerce_float(given.install_timeout, "budgets.install_timeout")
        elif isinstance(given, Mapping):
            given_mapping: dict[str, object] = {str(key): value for key, value in given.items()}
            unknown_budget = set(given_mapping) - set(_BUDGET_FIELD_NAMES)
            if unknown_budget:
                raise ValueError("unknown budget field(s): " + ", ".join(sorted(unknown_budget)))
            max_packages = budget_int(given_mapping, "max_packages")
            max_download_bytes = budget_int(given_mapping, "max_download_bytes")
            max_unpacked_bytes = budget_int(given_mapping, "max_unpacked_bytes")
            install_timeout = budget_float(given_mapping, "install_timeout")
        else:
            raise ValueError("budgets must be a Budgets instance or a mapping")
    else:
        max_packages = budget_int(overrides, "max_packages")
        max_download_bytes = budget_int(overrides, "max_download_bytes")
        max_unpacked_bytes = budget_int(overrides, "max_unpacked_bytes")
        install_timeout = budget_float(overrides, "install_timeout")

    return DepsConfig(
        cache_dir=cache_dir,
        offline=offline,
        index_url=index_url,
        wheelhouse=wheelhouse,
        entry_idle_ttl=entry_idle_ttl,
        cache_ttl=cache_ttl,
        cache_max_bytes=cache_max_bytes,
        sweep_interval=sweep_interval,
        budgets=Budgets(
            max_packages=max_packages,
            max_download_bytes=max_download_bytes,
            max_unpacked_bytes=max_unpacked_bytes,
            install_timeout=install_timeout,
        ),
    )


def _is_windows_reparse_point(st: os.stat_result) -> bool:
    if os.name != "nt":
        return False
    attributes = getattr(st, "st_file_attributes", 0)
    return bool(attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def check_cache_root(path: str) -> None:
    """Refuse an unsafe cache root.

    POSIX: refuse a symlink, a non-directory, a directory not owned by the
    current uid, or a group- or world-writable directory.  Windows: apply
    only the symlink/junction (reparse point) and directory checks; Windows
    ACLs and ownership are not examined.

    Raises:
        IntegrityError: With ``.reason`` set to ``missing``, ``symlink``,
            ``not_directory``, ``owner``, or ``permissions``.
    """
    expanded = os.path.expanduser(os.fspath(path))
    try:
        lst = os.lstat(expanded)
    except FileNotFoundError as exc:
        raise IntegrityError(f"cache root does not exist: {expanded}", reason="missing") from exc
    except OSError as exc:
        raise IntegrityError(
            f"cannot inspect cache root {expanded}: {exc}", reason="missing"
        ) from exc
    if stat.S_ISLNK(lst.st_mode) or _is_windows_reparse_point(lst):
        raise IntegrityError(
            f"cache root must not be a symlink or junction: {expanded}", reason="symlink"
        )
    if os.name == "posix":
        try:
            st = os.stat(expanded)
        except OSError as exc:
            raise IntegrityError(
                f"cannot stat cache root {expanded}: {exc}", reason="missing"
            ) from exc
        if not stat.S_ISDIR(st.st_mode):
            raise IntegrityError(
                f"cache root is not a directory: {expanded}", reason="not_directory"
            )
        if st.st_uid != os.geteuid():
            raise IntegrityError(
                f"cache root is owned by uid {st.st_uid}, not {os.geteuid()}: {expanded}",
                reason="owner",
            )
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise IntegrityError(
                f"cache root must not be group- or world-writable: {expanded}",
                reason="permissions",
            )
    elif not stat.S_ISDIR(lst.st_mode):
        raise IntegrityError(f"cache root is not a directory: {expanded}", reason="not_directory")


def secure_mkdir(path: str) -> str:
    """Create *path* and missing parents as 0700 directories; return the path.

    An existing directory is accepted only when :func:`check_cache_root`
    accepts it.

    Raises:
        ValueError: When *path* is not absolute.
        IntegrityError: When an existing path is unsafe or creation fails
            validation.
    """
    expanded = os.path.expanduser(os.fspath(path))
    if not os.path.isabs(expanded):
        raise ValueError(f"cache directory must be absolute or expand from '~': {path!r}")
    root = os.path.normpath(expanded)
    if os.path.lexists(root):
        check_cache_root(root)
        if os.name == "posix":
            with contextlib.suppress(OSError):
                os.chmod(root, 0o700)
        return root
    missing: list[str] = []
    current = root
    while not os.path.lexists(current):
        missing.append(current)
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent
    for directory in reversed(missing):
        with contextlib.suppress(FileExistsError):
            os.mkdir(directory, 0o700)
        with contextlib.suppress(OSError):
            os.chmod(directory, 0o700)
    check_cache_root(root)
    return root


def _is_within(root: str, candidate: str) -> bool:
    try:
        return os.path.commonpath((root, candidate)) == root
    except ValueError:
        return False


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_sha256_hex(value: object) -> bool:
    return (
        isinstance(value, str) and len(value) == 64 and all(char in _HEX_DIGITS for char in value)
    )


def _is_ignored_rel(rel: str) -> bool:
    if rel == MANIFEST_NAME:
        return True
    if "__pycache__" in rel.split("/"):
        return True
    return rel.endswith(".pyc")


def _validate_manifest_rel(rel: object) -> str:
    if not isinstance(rel, str) or not rel:
        raise IntegrityError(
            "manifest file path must be a non-empty string", reason="bad_manifest"
        )
    if "\\" in rel or rel.startswith("/") or ":" in rel.split("/")[0]:
        raise IntegrityError(
            f"manifest file path is not entry-relative POSIX: {rel!r}",
            reason="bad_manifest",
        )
    parts = rel.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise IntegrityError(
            f"manifest file path escapes the entry: {rel!r}", reason="bad_manifest"
        )
    if rel == MANIFEST_NAME:
        raise IntegrityError("manifest must not list itself", reason="bad_manifest")
    return rel


def _write_manifest_atomic(root: str, manifest: Mapping[str, object]) -> None:
    fd, tmp_path = tempfile.mkstemp(prefix=".manifest-", suffix=".tmp", dir=root)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(manifest, handle, sort_keys=True, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        if os.name == "posix":
            os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, os.path.join(root, MANIFEST_NAME))
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
        raise


def write_entry_manifest(path: str, extra: dict | None = None) -> dict[str, object]:
    """Hash the files in a cache entry and write ``manifest.json`` atomically.

    Canonical format: ``created`` and ``last_used`` (Unix seconds), ``key``
    (string), and ``files`` (relative POSIX path -> lowercase SHA-256 hex).
    ``__pycache__`` directories, ``*.pyc`` files, and ``manifest.json`` are
    excluded.  *extra* entries are copied in (for example ``created``,
    ``last_used``, ``key``), but it may not supply ``files``.

    Raises:
        ValueError: When *extra* is not a mapping or contains ``files``.
        IntegrityError: When *path* is not an existing directory.
    """
    root = os.path.expanduser(os.fspath(path))
    if not os.path.isdir(root):
        raise IntegrityError(f"cache entry directory does not exist: {root}", reason="missing")
    if extra is not None and not isinstance(extra, Mapping):
        raise ValueError("extra must be a mapping or None")
    extra_copy = dict(extra) if extra is not None else {}
    if "files" in extra_copy:
        raise ValueError("extra must not provide 'files'; hashes are computed")
    files: dict[str, str] = {}
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(name for name in dirnames if name != "__pycache__")
        for name in sorted(filenames):
            full = os.path.join(current, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if _is_ignored_rel(rel):
                continue
            files[rel] = _sha256_file(full)
    now = time.time()
    manifest: dict[str, object] = {"created": now, "last_used": now, "key": ""}
    manifest.update(extra_copy)
    manifest["files"] = files
    _write_manifest_atomic(root, manifest)
    return manifest


def _load_entry_manifest(root: str) -> dict[str, str]:
    manifest_path = os.path.join(root, MANIFEST_NAME)
    root_real = os.path.realpath(root)
    try:
        lst = os.lstat(manifest_path)
    except FileNotFoundError as exc:
        raise IntegrityError(
            f"cache entry manifest is missing: {manifest_path}", reason="missing"
        ) from exc
    if stat.S_ISLNK(lst.st_mode) and not _is_within(root_real, os.path.realpath(manifest_path)):
        raise IntegrityError(
            "cache entry manifest is a symlink pointing outside the entry", reason="symlink"
        )
    try:
        with open(manifest_path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IntegrityError(
            f"cache entry manifest is unreadable: {manifest_path}", reason="bad_manifest"
        ) from exc
    if not isinstance(data, dict):
        raise IntegrityError("cache entry manifest must be a JSON object", reason="bad_manifest")
    for meta_key in ("created", "last_used"):
        if meta_key in data and (
            isinstance(data[meta_key], bool) or not isinstance(data[meta_key], (int, float))
        ):
            raise IntegrityError(f"manifest {meta_key} must be a number", reason="bad_manifest")
    if "key" in data and not isinstance(data["key"], str):
        raise IntegrityError("manifest key must be a string", reason="bad_manifest")
    raw_files = data.get("files")
    if not isinstance(raw_files, dict):
        raise IntegrityError("manifest files must be a mapping", reason="bad_manifest")
    files: dict[str, str] = {}
    for rel, expected in raw_files.items():
        rel_norm = _validate_manifest_rel(rel)
        if not _is_sha256_hex(expected):
            raise IntegrityError(
                f"manifest digest for {rel_norm!r} is not a sha256 hex digest",
                reason="bad_manifest",
            )
        files[rel_norm] = expected.lower()
    return files


def verify_cache_entry(path: str) -> None:
    """Verify a cache entry against its hash manifest.

    Recomputes SHA-256 for every listed file, refuses missing or unlisted
    files (ignoring ``__pycache__``, ``*.pyc``, and ``manifest.json``), and
    refuses symlinks resolving outside the entry.  Verification is a point-in-
    time check; a same-uid process can modify files after it returns.

    Raises:
        IntegrityError: With ``.reason`` set to ``missing``, ``mismatch``,
            ``unlisted``, ``symlink``, or ``bad_manifest``.
    """
    root = os.path.expanduser(os.fspath(path))
    try:
        lst = os.lstat(root)
    except FileNotFoundError as exc:
        raise IntegrityError(f"cache entry does not exist: {root}", reason="missing") from exc
    if not stat.S_ISDIR(lst.st_mode) and not os.path.isdir(root):
        raise IntegrityError(f"cache entry is not a directory: {root}", reason="missing")
    root_real = os.path.realpath(root)
    files = _load_entry_manifest(root)

    for rel, expected in files.items():
        full = os.path.join(root, *rel.split("/"))
        real = os.path.realpath(full)
        if not _is_within(root_real, real):
            raise IntegrityError(
                f"cache entry file points outside the entry: {rel}", reason="symlink"
            )
        try:
            entry_stat = os.lstat(full)
        except FileNotFoundError as exc:
            raise IntegrityError(
                f"listed cache entry file is missing: {rel}", reason="missing"
            ) from exc
        if not stat.S_ISLNK(entry_stat.st_mode) and not stat.S_ISREG(entry_stat.st_mode):
            raise IntegrityError(
                f"listed cache entry path is not a regular file: {rel}", reason="mismatch"
            )
        try:
            actual = _sha256_file(full)
        except FileNotFoundError as exc:
            raise IntegrityError(
                f"listed cache entry file is missing: {rel}", reason="missing"
            ) from exc
        except OSError as exc:
            raise IntegrityError(
                f"listed cache entry file is unreadable: {rel}: {exc}", reason="mismatch"
            ) from exc
        if not hmac.compare_digest(actual, expected):
            raise IntegrityError(f"hash mismatch for cache entry file: {rel}", reason="mismatch")

    for current, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        kept_dirs: list[str] = []
        for name in sorted(dirnames):
            if name == "__pycache__":
                continue
            full_dir = os.path.join(current, name)
            if os.path.islink(full_dir):
                if not _is_within(root_real, os.path.realpath(full_dir)):
                    raise IntegrityError(
                        f"cache entry directory symlink points outside: {name}",
                        reason="symlink",
                    )
                continue
            kept_dirs.append(name)
        dirnames[:] = kept_dirs
        for name in sorted(filenames):
            full_file = os.path.join(current, name)
            rel = os.path.relpath(full_file, root).replace(os.sep, "/")
            if _is_ignored_rel(rel):
                continue
            if os.path.islink(full_file) and not _is_within(
                root_real, os.path.realpath(full_file)
            ):
                raise IntegrityError(
                    f"cache entry symlink points outside the entry: {rel}", reason="symlink"
                )
            if rel not in files:
                raise IntegrityError(f"unlisted file in cache entry: {rel}", reason="unlisted")


def _read_codecell_record() -> tuple[str, str] | None:
    """Return ``(site_root, RECORD_text)`` for the installed codecell, if any."""
    try:
        dist = importlib.metadata.distribution("codecell")
    except importlib.metadata.PackageNotFoundError:
        return None
    try:
        root = str(dist.locate_file(""))
    except (AttributeError, OSError):
        return None
    try:
        record = dist.read_text("RECORD")
    except (OSError, FileNotFoundError):
        return None
    if record is None:
        return None
    return root, record


def verify_codecell_files() -> bool:
    """Verify installed ``codecell/*.py`` files against the wheel ``RECORD``.

    Returns ``True`` when at least one ``codecell/*.py`` entry was checked and
    matched.  Returns ``False`` when no dist-info/RECORD is available
    (editable install or source tree), without raising.

    Only paths under the installed ``codecell`` package directory are read.
    An attacker who can rewrite both a module and its ``RECORD`` defeats this
    check: it is detection, not prevention.

    Raises:
        IntegrityError: With ``.reason`` ``missing``, ``mismatch``,
            ``symlink``, or ``bad_manifest`` on a failed check.
    """
    loaded = _read_codecell_record()
    if loaded is None:
        return False
    root, record_text = loaded
    pkg_real = os.path.realpath(os.path.join(root, "codecell"))
    checked = 0
    for row in csv.reader(record_text.splitlines()):
        if not row:
            continue
        rel = row[0]
        if not rel.startswith("codecell/") or not rel.endswith(".py"):
            continue
        parts = rel.split("/")
        if any(part in ("", ".", "..") for part in parts) or ":" in parts[0]:
            raise IntegrityError(
                f"malformed codecell path in RECORD: {rel!r}", reason="bad_manifest"
            )
        if len(row) < 3:
            raise IntegrityError(f"malformed RECORD row for {rel}", reason="bad_manifest")
        digest_field = row[1]
        if not digest_field.startswith("sha256="):
            raise IntegrityError(
                f"unsupported digest for {rel}: {digest_field!r}", reason="bad_manifest"
            )
        encoded = digest_field[len("sha256=") :]
        try:
            expected = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        except (binascii.Error, ValueError) as exc:
            raise IntegrityError(
                f"malformed RECORD digest for {rel}", reason="bad_manifest"
            ) from exc
        if len(expected) != hashlib.sha256().digest_size:
            raise IntegrityError(
                f"malformed RECORD digest length for {rel}", reason="bad_manifest"
            )
        full = os.path.join(root, *parts)
        real = os.path.realpath(full)
        if not _is_within(pkg_real, real):
            raise IntegrityError(
                f"codecell file escapes the package directory: {rel}", reason="symlink"
            )
        try:
            entry_stat = os.lstat(full)
        except FileNotFoundError as exc:
            raise IntegrityError(
                f"codecell file listed in RECORD is missing: {rel}", reason="missing"
            ) from exc
        if not stat.S_ISLNK(entry_stat.st_mode) and not stat.S_ISREG(entry_stat.st_mode):
            raise IntegrityError(f"codecell path is not a regular file: {rel}", reason="mismatch")
        try:
            actual = bytes.fromhex(_sha256_file(full))
        except FileNotFoundError as exc:
            raise IntegrityError(
                f"codecell file listed in RECORD is missing: {rel}", reason="missing"
            ) from exc
        if not hmac.compare_digest(actual, expected):
            raise IntegrityError(f"hash mismatch for codecell file: {rel}", reason="mismatch")
        checked += 1
    return checked != 0
