"""Sealed configuration and integrity checks for dependency environments (#47).

The module has four parts:

- :func:`load_config` builds the frozen deployment :class:`DepsConfig` from
  constructor arguments and a one-time snapshot of ``CODECELL_*`` variables
  (and of ``HOME``/``USERPROFILE`` for ``~`` expansion), then always passes the
  result through :func:`validate_config`.  When no cache directory is given,
  the per-OS default is resolved from that same snapshot and stored as an
  absolute path, so later environment changes cannot move the cache root.
  Arguments win over the environment;
  an explicit ``None`` argument means "use the built-in default" (the
  environment is not consulted for that key); an empty environment value is
  treated as unset for every variable.  Unknown keys, invalid values, and
  conflicting settings (``offline=True`` together with ``index_url``) raise
  :class:`ValueError`.  Bare ``DepsConfig(...)`` construction is NOT
  validated; only :func:`validate_config` and :func:`load_config` validate.
- :func:`check_cache_root`, :func:`secure_mkdir`, and
  :func:`secure_tree_perms` guard the cache directory.  Properties checked
  today (POSIX): the root and every component below the boundary (default:
  the user's home directory) is a real directory (no symlink), owned by the
  current euid, and not group- or world-writable; :func:`secure_mkdir` creates
  directories 0700 and fixes modes through file descriptors opened with
  ``O_NOFOLLOW``; :func:`secure_tree_perms` sets 0700 directories and 0600
  files (0700 for files that already carry the owner-exec bit, such as venv
  ``bin`` entries) in trees that codecell creates.  Nothing is checked at or
  above the boundary.  On Windows only the symlink/junction and directory
  checks apply; ACLs and ownership are not examined.
- :func:`write_entry_manifest`, :func:`read_entry_manifest`,
  :func:`touch_entry_manifest`, and :func:`verify_cache_entry` define and check
  the canonical cache-entry manifest.  :func:`write_entry_manifest` is the
  single writer of the canonical format; #45/#51 must call it (and
  :func:`touch_entry_manifest`) instead of writing ``manifest.json`` itself.
- :func:`verify_codecell_files` compares the installed ``codecell`` package
  files with the wheel ``RECORD`` of the distribution that owns the imported
  package.  It returns :data:`VERIFIED` or :data:`UNVERIFIABLE`, and raises
  :class:`IntegrityError` on a mismatch (or on ``UNVERIFIABLE`` unless
  ``allow_unverified=True``).

Shared manifest-index helpers (:data:`MANIFEST_INDEX_MAX_BYTES`,
:func:`finite_json_number`, and :func:`read_regular_json_file`) bound and
validate the cache-side manifest-index files used by ``_deps_runtime`` and
``_deps_env``.

``_deps_runtime`` calls :func:`load_config` through
``configure_dependencies``/``get_dependency_config`` and calls
:func:`verify_codecell_files` before dependency provisioning; ``_deps_env``
calls the entry-manifest functions.

Canonical cache-entry manifest format
-------------------------------------

``manifest.json`` is a UTF-8 JSON object::

    {"format": 1, "created": <unix float>, "last_used": <unix float>,
     "key": "<string>", ...extra keys,
     "files": [
       {"path": "<relative posix path>", "sha256": "<64 lowercase hex>", "size": <int>},
       {"path": "<relative posix path>", "symlink": "<relative target text or 'external'>"}
     ]}

``files`` is sorted by ``path``.  Every regular file and every symlink (file
or directory) in the entry tree is listed, including ``*.pyc`` and
``__pycache__`` contents, except the entry-root ``manifest.json`` and
entry-root ``.manifest-*.tmp`` leftovers.  Symlinks are recorded and never
followed.  A symlink record carries no hash; its target text is recorded only
when the target is relative and resolves (lexically) inside the entry,
otherwise the literal string ``"external"`` is recorded, so no absolute path
leaks and the manifest is deterministic across builds.  A venv's ``bin/python``
symlink to the host interpreter therefore verifies as ``external`` and is
accepted only when listed.

:func:`verify_cache_entry` requires exact set equality between listed and
present entries.  Each failure raises :class:`IntegrityError` with ``.reason``
one of ``missing``, ``mismatch``, ``unlisted``, ``symlink``, ``special``,
``not_directory``, ``bad_manifest``, or ``unreadable``.

Bytecode is hashed and listed like any file because a sourceless or
unchecked-hash ``.pyc`` is an import path.  Provisioning must therefore be
followed by a pre-compile (or runs must set ``PYTHONDONTWRITEBYTECODE=1`` and
``-B``) so the tree is stable after the manifest is written.

Integrity checks are detection, not prevention.  A same-uid process can still
rewrite a cache entry, or a codecell module and its ``RECORD``, between
verification and use.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import csv
import dataclasses
import enum
import errno
import hashlib
import hmac
import importlib.metadata
import io
import json
import math
import ntpath
import os
import posixpath
import re
import stat
import sys
import tempfile
import time
import urllib.parse
from collections.abc import Mapping
from dataclasses import fields
from typing import Any, cast

from ._deps_types import Budgets, DepsConfig, IntegrityError

__all__ = [
    "MANIFEST_INDEX_MAX_BYTES",
    "MANIFEST_NAME",
    "MAX_SAFE_JSON_INT",
    "UNVERIFIABLE",
    "VERIFIED",
    "VerifyState",
    "check_cache_root",
    "default_cache_root",
    "finite_json_number",
    "load_config",
    "read_entry_manifest",
    "read_regular_json_file",
    "secure_mkdir",
    "secure_tree_perms",
    "touch_entry_manifest",
    "validate_config",
    "verify_cache_entry",
    "verify_codecell_files",
    "write_entry_manifest",
]

MANIFEST_NAME = "manifest.json"
MANIFEST_FORMAT = 1
#: Shared size cap for cache-side manifest-index JSON files (4 MiB).
MANIFEST_INDEX_MAX_BYTES = 4 * 1024 * 1024
#: Largest integer accepted in manifest-index JSON without precision loss.
MAX_SAFE_JSON_INT = 1 << 53

_TRUE_WORDS = frozenset({"1", "true", "yes", "on"})
_FALSE_WORDS = frozenset({"0", "false", "no", "off"})
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_HEX_LOWER = frozenset("0123456789abcdef")
_UNSAFE_URL_CHARS = re.compile(r"[\x00-\x20\x7f\\]")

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

_TEN_YEARS = 10 * 365 * 24 * 3600.0
_PEBIBYTE = 1 << 50
#: Inclusive upper bounds for numeric settings (lower bound is "> 0").
_UPPER_BOUNDS: dict[str, float | int] = {
    "entry_idle_ttl": _TEN_YEARS,
    "cache_ttl": _TEN_YEARS,
    "sweep_interval": _TEN_YEARS,
    "cache_max_bytes": _PEBIBYTE,
    "max_packages": 10_000,
    "max_download_bytes": _PEBIBYTE,
    "max_unpacked_bytes": _PEBIBYTE,
    "install_timeout": 86400.0,
}
_MAX_INT_DIGITS = 20


def _env_text(env: Mapping[str, str], name: str) -> str | None:
    """Return the stripped environment value, or ``None`` when absent or empty."""
    raw = env.get(name)
    if raw is None:
        return None
    text = raw.strip()
    return text or None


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
        return _parse_env_bool(name, value.strip())
    raise ValueError(f"{name} must be a bool, got {value!r}")


def _parse_env_float(name: str, text: str) -> float:
    if not text.isascii() or "_" in text:
        raise ValueError(f"{name} must be a positive number, got {text!r}")
    try:
        value = float(text)
    except (ValueError, OverflowError) as exc:
        raise ValueError(f"{name} must be a positive number, got {text!r}") from exc
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be a positive finite number, got {text!r}")
    return value


def _parse_env_int(name: str, text: str) -> int:
    """Parse plain decimal digits: no sign, no underscore, no whitespace."""
    if not (text.isascii() and text.isdecimal()) or len(text) > _MAX_INT_DIGITS:
        raise ValueError(f"{name} must be a positive integer of plain digits, got {text!r}")
    value = int(text)
    if value <= 0:
        raise ValueError(f"{name} must be a positive integer, got {text!r}")
    return value


def _coerce_float(value: object, name: str, key: str | None = None) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a positive number, got {value!r}")
    try:
        number = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} is too large: {value!r}") from exc
    if not math.isfinite(number) or number <= 0:
        raise ValueError(f"{name} must be a positive finite number, got {value!r}")
    limit = _UPPER_BOUNDS.get(key or name)
    if limit is not None and number > limit:
        raise ValueError(f"{name} must be at most {limit}, got {value!r}")
    return number


def _coerce_int(value: object, name: str, key: str | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be a positive integer, got {value!r}")
    if value <= 0:
        raise ValueError(f"{name} must be a positive integer, got {value!r}")
    limit = _UPPER_BOUNDS.get(key or name)
    if limit is not None and value > limit:
        raise ValueError(f"{name} must be at most {limit}, got {value!r}")
    return value


def _home_from_env(env: Mapping[str, str]) -> str | None:
    """Return the home directory from the env snapshot (pwd fallback on POSIX)."""
    home = env.get("USERPROFILE" if os.name == "nt" else "HOME")
    if home:
        return home
    if os.name == "posix":
        try:
            import pwd

            return pwd.getpwuid(os.geteuid()).pw_dir
        except (ImportError, KeyError, OSError):
            return None
    return None


def default_cache_root(
    platform_name: str | None = None,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Return the per-OS default cache root.

    Linux and other POSIX systems honour ``XDG_CACHE_HOME``; Windows uses
    ``%LOCALAPPDATA%\\codecell\\Cache``; macOS uses
    ``~/Library/Caches/codecell``.  The *platform_name* and *environ*
    arguments exist for deterministic tests; the separator style follows
    *platform_name*, not the running host.
    """
    plat = sys.platform if platform_name is None else platform_name
    env = os.environ if environ is None else environ
    home = env.get("HOME") or env.get("USERPROFILE") or os.path.expanduser("~")
    if plat.startswith("win"):
        join = ntpath.join
        base = env.get("LOCALAPPDATA") or join(home, "AppData", "Local")
        return join(base, "codecell", "Cache")
    join = posixpath.join
    if plat == "darwin":
        return join(home, "Library", "Caches", "codecell")
    xdg = env.get("XDG_CACHE_HOME")
    base = xdg if xdg else join(home, ".cache")
    return join(base, "codecell")


def _default_cache_root_from_env(env: Mapping[str, str], home: str | None) -> str:
    """Resolve the default cache root from the load_config snapshot."""
    if home is None:
        raise ValueError("cannot determine the default cache directory: home is unknown")
    plat = sys.platform
    if plat.startswith("win"):
        base = env.get("LOCALAPPDATA") or os.path.join(home, "AppData", "Local")
        result = os.path.join(base, "codecell", "Cache")
    elif plat == "darwin":
        result = os.path.join(home, "Library", "Caches", "codecell")
    else:
        xdg = env.get("XDG_CACHE_HOME")
        base = xdg if xdg else os.path.join(home, ".cache")
        result = os.path.join(base, "codecell")
    if not os.path.isabs(result):
        raise ValueError(f"default cache directory is not absolute: {result!r}")
    return os.path.normpath(result)


def finite_json_number(value: object) -> float | None:
    """Return *value* as a finite bounded number, or ``None`` when malformed.

    Booleans, non-numbers, non-finite floats, values whose float conversion
    overflows, and integers or floats outside ``[-2**53, 2**53]`` are refused.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, int):
        if value < -MAX_SAFE_JSON_INT or value > MAX_SAFE_JSON_INT:
            return None
        return float(value)
    try:
        number = float(value)
    except (OverflowError, ValueError):
        return None
    if not math.isfinite(number) or abs(number) > MAX_SAFE_JSON_INT:
        return None
    return number


def read_regular_json_file(
    path: str, *, max_bytes: int = MANIFEST_INDEX_MAX_BYTES
) -> object | None:
    """Read one regular JSON file without following links; ``None`` on refusal.

    The file is opened with ``O_NOFOLLOW`` (where available), must be a regular
    file, and is read with a hard *max_bytes* cap.  Malformed JSON, invalid
    UTF-8, excessive nesting (``RecursionError``), and numeric conversion
    errors all return ``None``.  Read errors return ``None`` as well.
    """
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return None
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None
            chunks.append(chunk)
    except OSError:
        return None
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)
    try:
        return json.loads(b"".join(chunks).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, OverflowError, RecursionError):
        return None


def _resolve_path(value: object, name: str, home: str | None) -> str:
    """Return a normalised absolute path; only ``~`` and ``~/...`` expand."""
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a path string, got {value!r}")
    text = value.strip()
    if not text:
        raise ValueError(f"{name} must not be empty")
    if "\x00" in text:
        raise ValueError(f"{name} must not contain NUL")
    if text == "~" or text.startswith("~/") or (os.sep == "\\" and text.startswith("~\\")):
        if not home or not os.path.isabs(home):
            raise ValueError(f"{name} uses '~' but no absolute home directory is known")
        text = home.rstrip("/\\") + text[1:] if text != "~" else home
    if not os.path.isabs(text):
        raise ValueError(f"{name} must be absolute or start with '~': {value!r}")
    return os.path.normpath(text)


def _validate_index_url(value: object, name: str = "index_url") -> str:
    """Validate an index URL and return a canonical form built from its parts."""
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a URL string, got {value!r}")
    text = value.strip()
    if not text:
        raise ValueError(f"{name} must not be empty")
    if not text.isascii() or _UNSAFE_URL_CHARS.search(text):
        raise ValueError(f"{name} must not contain whitespace, control characters, or '\\'")
    try:
        parts = urllib.parse.urlsplit(text)
        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"{name} is not a valid URL: {value!r}") from exc
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"{name} must use https (http only for loopback), got {value!r}")
    if not host:
        raise ValueError(f"{name} must include a host, got {value!r}")
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        raise ValueError(f"{name} must not contain credentials (userinfo)")
    if parts.fragment:
        raise ValueError(f"{name} must not contain a fragment")
    host = host.lower()
    if scheme == "http" and host not in _LOOPBACK_HOSTS:
        raise ValueError(
            f"{name} must use https unless the host is localhost, 127.0.0.1, or ::1: {value!r}"
        )
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc = f"{netloc}:{port}"
    return urllib.parse.urlunsplit((scheme, netloc, parts.path, parts.query, ""))


def _validate_wheelhouse(path: str, name: str) -> str:
    """Require an existing, safe (not symlinked, not foreign/writable) directory."""
    try:
        check_cache_root(path)
    except IntegrityError as exc:
        raise ValueError(f"{name} is not a safe directory ({exc.reason}): {path!r}") from exc
    return path


def validate_config(config: DepsConfig) -> DepsConfig:
    """Validate every field of *config* and return a normalised copy.

    Checks types, finite positive numbers with documented upper bounds
    (``entry_idle_ttl``/``cache_ttl``/``sweep_interval`` at most ten years,
    ``cache_max_bytes``/``max_download_bytes``/``max_unpacked_bytes`` at most
    2**50, ``max_packages`` at most 10000, ``install_timeout`` at most 24 h),
    absolute ``cache_dir``/``wheelhouse`` paths (no ``~`` expansion here),
    a canonical ``index_url``, and the safety of the wheelhouse directory.
    :func:`load_config` always calls this.  Constructing ``DepsConfig(...)``
    directly performs no validation.

    Raises:
        ValueError: On an invalid value or ``offline=True`` with ``index_url``.
    """
    if not isinstance(config, DepsConfig):
        raise ValueError("config must be a DepsConfig")
    if not isinstance(config.offline, bool):
        raise ValueError(f"offline must be a bool, got {config.offline!r}")
    if not isinstance(config.budgets, Budgets):
        raise ValueError("budgets must be a Budgets instance")
    cache_dir = (
        None if config.cache_dir is None else _resolve_path(config.cache_dir, "cache_dir", None)
    )
    index_url = None if config.index_url is None else _validate_index_url(config.index_url)
    wheelhouse = None
    if config.wheelhouse is not None:
        wheelhouse = _validate_wheelhouse(
            _resolve_path(config.wheelhouse, "wheelhouse", None), "wheelhouse"
        )
    if config.offline and index_url is not None:
        raise ValueError("offline=True conflicts with index_url; set only one of them")
    budgets = config.budgets
    return dataclasses.replace(
        config,
        cache_dir=cache_dir,
        index_url=index_url,
        wheelhouse=wheelhouse,
        entry_idle_ttl=_coerce_float(config.entry_idle_ttl, "entry_idle_ttl"),
        cache_ttl=_coerce_float(config.cache_ttl, "cache_ttl"),
        cache_max_bytes=_coerce_int(config.cache_max_bytes, "cache_max_bytes"),
        sweep_interval=_coerce_float(config.sweep_interval, "sweep_interval"),
        budgets=Budgets(
            max_packages=_coerce_int(budgets.max_packages, "budgets.max_packages", "max_packages"),
            max_download_bytes=_coerce_int(
                budgets.max_download_bytes, "budgets.max_download_bytes", "max_download_bytes"
            ),
            max_unpacked_bytes=_coerce_int(
                budgets.max_unpacked_bytes, "budgets.max_unpacked_bytes", "max_unpacked_bytes"
            ),
            install_timeout=_coerce_float(
                budgets.install_timeout, "budgets.install_timeout", "install_timeout"
            ),
        ),
    )


def load_config(**overrides: object) -> DepsConfig:
    """Build the validated, frozen deployment config from arguments and env.

    The environment (including ``HOME``/``USERPROFILE``) is read into a local
    snapshot once at call time; no later ``os.environ`` read happens, later
    changes are ignored, and the returned :class:`DepsConfig` is frozen with no
    setter.  Explicit keyword arguments win over the environment, key by key.
    An explicit ``None`` means "use the built-in default" and skips the
    environment for that key.  An empty (or all-whitespace) environment value
    is treated as unset, for every variable.  Integers are plain ASCII digits
    only (no sign, no ``_``).  A mapping passed as ``budgets`` is copied
    immediately.  Individual budget fields may be passed instead of
    ``budgets``, but not together with it.

    ``cache_dir`` and ``wheelhouse`` must be absolute or start with ``~``
    (only ``~`` and ``~/...`` expand).  When no cache directory is configured,
    the per-OS default root is resolved once from the same environment snapshot
    and stored as an absolute path.  ``offline=True`` together with
    ``index_url`` is a conflict and raises.  Offline mode with neither a cache
    directory nor a wheelhouse is allowed; a cache miss fails later.

    Raises:
        ValueError: On an unknown override key, an invalid value, or a
            conflicting setting.
    """
    env = dict(os.environ)
    home = _home_from_env(env)
    unknown = set(overrides) - _CONFIG_FIELD_NAMES - set(_BUDGET_FIELD_NAMES)
    if unknown:
        raise ValueError(f"unknown configuration override(s): {', '.join(sorted(unknown))}")
    given_fields = {n for n in _BUDGET_FIELD_NAMES if overrides.get(n) is not None}
    if overrides.get("budgets") is not None and given_fields:
        raise ValueError(
            "pass either budgets or individual budget fields, not both: "
            f"{', '.join(sorted(given_fields))}"
        )

    defaults = DepsConfig()

    def explicit(name: str) -> bool:
        return overrides.get(name) is not None

    def pick(name: str, parse_env: Any, default: Any) -> Any:
        if name in overrides:
            return overrides[name] if explicit(name) else default
        env_name = _ENV_NAMES[name]
        text = _env_text(env, env_name)
        return parse_env(env_name, text) if text is not None else default

    def path_value(name: str) -> str | None:
        if name in overrides:
            if not explicit(name):
                return None
            return _resolve_path(overrides[name], name, home)
        env_name = _ENV_NAMES[name]
        text = _env_text(env, env_name)
        return _resolve_path(text, env_name, home) if text is not None else None

    offline_raw = pick("offline", _parse_env_bool, defaults.offline)
    offline = _coerce_bool(offline_raw, "offline")

    budget_source: dict[str, object] = {}
    budget_env_free = False
    given = overrides.get("budgets")
    if given is None:
        budget_source = {n: overrides[n] for n in given_fields}
    elif isinstance(given, Budgets):
        budget_source = {n: getattr(given, n) for n in _BUDGET_FIELD_NAMES}
        budget_env_free = True
    elif isinstance(given, Mapping):
        budget_source = {str(key): value for key, value in given.items() if value is not None}
        unknown_budget = set(budget_source) - set(_BUDGET_FIELD_NAMES)
        if unknown_budget:
            raise ValueError("unknown budget field(s): " + ", ".join(sorted(unknown_budget)))
    else:
        raise ValueError("budgets must be a Budgets instance or a mapping")
    if "budgets" in overrides and given is None and not given_fields:
        none_names = set(_BUDGET_FIELD_NAMES)
    elif isinstance(given, Mapping):
        none_names = {str(k) for k, v in given.items() if v is None}
    else:
        none_names = {n for n in _BUDGET_FIELD_NAMES if n in overrides and overrides[n] is None}
    budget_defaults = Budgets()
    budget_values: dict[str, Any] = {}
    for name in _BUDGET_FIELD_NAMES:
        if name in none_names:
            budget_values[name] = getattr(budget_defaults, name)
            continue
        if name in budget_source:
            budget_values[name] = budget_source[name]
            continue
        env_name = _BUDGET_ENV_NAMES[name]
        text = None if budget_env_free else _env_text(env, env_name)
        if text is None:
            budget_values[name] = getattr(budget_defaults, name)
        elif name == "install_timeout":
            budget_values[name] = _parse_env_float(env_name, text)
        else:
            budget_values[name] = _parse_env_int(env_name, text)

    index_text = pick("index_url", lambda _n, text: text, defaults.index_url)
    cache_dir = path_value("cache_dir")
    if cache_dir is None:
        cache_dir = _resolve_path(_default_cache_root_from_env(env, home), "cache_dir", None)
    config = DepsConfig(
        cache_dir=cache_dir,
        offline=offline,
        index_url=index_text,
        wheelhouse=path_value("wheelhouse"),
        entry_idle_ttl=pick("entry_idle_ttl", _parse_env_float, defaults.entry_idle_ttl),
        cache_ttl=pick("cache_ttl", _parse_env_float, defaults.cache_ttl),
        cache_max_bytes=pick("cache_max_bytes", _parse_env_int, defaults.cache_max_bytes),
        sweep_interval=pick("sweep_interval", _parse_env_float, defaults.sweep_interval),
        budgets=Budgets(**budget_values),
    )
    return validate_config(config)


# ---------------------------------------------------------------------------
# Cache directory safety
# ---------------------------------------------------------------------------

_O_DIR_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_O_FILE_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)


def _is_windows_reparse_point(st: os.stat_result) -> bool:
    if os.name != "nt":
        return False
    attributes = getattr(st, "st_file_attributes", 0)
    return bool(attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def _default_boundary() -> str | None:
    """Return the current user's home directory from the account database."""
    if os.name != "posix":
        return None
    try:
        import pwd

        home = pwd.getpwuid(os.geteuid()).pw_dir
    except (ImportError, KeyError, OSError):
        return None
    return os.path.normpath(home) if home and os.path.isabs(home) else None


def _check_component(st: os.stat_result, path: str, *, require_dir: bool = True) -> None:
    """Apply the POSIX directory rules to one already-stat'ed component."""
    if stat.S_ISLNK(st.st_mode):
        raise IntegrityError(f"path component must not be a symlink: {path}", reason="symlink")
    if require_dir and not stat.S_ISDIR(st.st_mode):
        raise IntegrityError(f"path component is not a directory: {path}", reason="not_directory")
    if st.st_uid != os.geteuid():
        raise IntegrityError(
            f"{path} is owned by uid {st.st_uid}, not {os.geteuid()}", reason="owner"
        )
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise IntegrityError(f"{path} must not be group- or world-writable", reason="permissions")


def _open_dir_nofollow(path: str, *, dir_fd: int | None = None) -> int:
    """Open a directory without following a final symlink; map errors."""
    try:
        return os.open(path, _O_DIR_FLAGS, dir_fd=dir_fd)
    except FileNotFoundError as exc:
        raise IntegrityError(f"directory does not exist: {path}", reason="missing") from exc
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR) and dir_fd is None:
            # Linux reports ENOTDIR (not ELOOP) for O_DIRECTORY|O_NOFOLLOW on a symlink.
            with contextlib.suppress(OSError, ValueError):
                if stat.S_ISLNK(os.lstat(path).st_mode):
                    raise IntegrityError(f"{path} is a symlink", reason="symlink") from exc
        if exc.errno == errno.ELOOP:
            raise IntegrityError(f"{path} is a symlink", reason="symlink") from exc
        if exc.errno == errno.ENOTDIR:
            raise IntegrityError(f"{path} is not a directory", reason="not_directory") from exc
        raise IntegrityError(f"cannot open {path}: {exc}", reason="unreadable") from exc
    except ValueError as exc:
        raise IntegrityError(f"invalid path: {path!r}", reason="bad_path") from exc


def check_cache_root(path: str, *, boundary: str | None = None) -> None:
    """Refuse an unsafe cache root or an unsafe ancestor of it.

    POSIX: the root must be a real directory (not a symlink), owned by the
    current euid, and not group- or world-writable.  Every ancestor *below the
    boundary* must satisfy the same rules.  The boundary defaults to the
    current user's home directory (from the account database); the boundary
    itself and everything above it (``/``, ``/home``, ``/tmp`` ...) are not
    checked, so a root outside the boundary has only its own component
    checked.  Pass ``boundary`` to move the line.  Windows: only the
    symlink/junction (reparse point) and directory checks apply to the root;
    ACLs and ownership are not examined.  The check is path-based for the
    ancestors and point-in-time.

    Raises:
        ValueError: When *path* is not absolute.
        IntegrityError: With ``.reason`` ``missing``, ``symlink``,
            ``not_directory``, ``owner``, ``permissions``, ``unreadable`` or
            ``bad_path``.
    """
    expanded = os.fspath(path)
    if not os.path.isabs(expanded):
        raise ValueError(f"cache root must be absolute: {path!r}")
    root = os.path.normpath(expanded)
    if os.name != "posix":
        try:
            lst = os.lstat(root)
        except FileNotFoundError as exc:
            raise IntegrityError(f"cache root does not exist: {root}", reason="missing") from exc
        except (OSError, ValueError) as exc:
            raise IntegrityError(f"cannot inspect {root}: {exc}", reason="unreadable") from exc
        if stat.S_ISLNK(lst.st_mode) or _is_windows_reparse_point(lst):
            raise IntegrityError(
                f"cache root must not be a symlink or junction: {root}", reason="symlink"
            )
        if not stat.S_ISDIR(lst.st_mode):
            raise IntegrityError(f"cache root is not a directory: {root}", reason="not_directory")
        return
    base = os.path.normpath(boundary) if boundary is not None else _default_boundary()
    if base is not None and root != base and _is_within(base, root):
        relative = os.path.relpath(root, base).split(os.sep)
        current = base
        for part in relative[:-1]:
            current = os.path.join(current, part)
            try:
                st = os.lstat(current)
            except FileNotFoundError as exc:
                raise IntegrityError(
                    f"missing path component: {current}", reason="missing"
                ) from exc
            except (OSError, ValueError) as exc:
                raise IntegrityError(
                    f"cannot inspect {current}: {exc}", reason="unreadable"
                ) from exc
            _check_component(st, current)
    fd = _open_dir_nofollow(root)
    try:
        _check_component(os.fstat(fd), root)
    finally:
        os.close(fd)


def secure_mkdir(path: str, *, boundary: str | None = None) -> str:
    """Create *path* and missing parents as 0700 directories; return the path.

    On POSIX each new directory is created with ``mkdir(dir_fd=...)`` below an
    already-opened parent and fixed with ``fchmod`` on a descriptor opened
    with ``O_NOFOLLOW``, so a swapped-in symlink is not followed.  An existing
    root is accepted only when :func:`check_cache_root` accepts it, and is then
    set to 0700 through a descriptor.  Pre-existing ancestors are checked by
    :func:`check_cache_root` (below *boundary*) and never modified.

    Raises:
        ValueError: When *path* is not absolute.
        IntegrityError: When an existing path is unsafe or creation fails.
    """
    expanded = os.fspath(path)
    if not os.path.isabs(expanded):
        raise ValueError(f"cache directory must be absolute: {path!r}")
    root = os.path.normpath(expanded)
    if os.name != "posix":
        try:
            os.makedirs(root, mode=0o700, exist_ok=True)
        except (OSError, ValueError) as exc:
            raise IntegrityError(f"cannot create {root}: {exc}", reason="unreadable") from exc
        check_cache_root(root)
        return root
    missing: list[str] = []
    current = root
    while not os.path.lexists(current):
        missing.append(os.path.basename(current))
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent
    if not missing:
        check_cache_root(root, boundary=boundary)
        fd = _open_dir_nofollow(root)
        try:
            os.fchmod(fd, 0o700)
        except OSError as exc:
            raise IntegrityError(f"cannot chmod {root}: {exc}", reason="permissions") from exc
        finally:
            os.close(fd)
        return root
    # The first existing ancestor may sit above the boundary (for example a
    # symlinked /var on macOS), so it is opened following links; every
    # directory created below it is opened with O_NOFOLLOW.
    try:
        fd = os.open(current, _O_DIR_FLAGS & ~getattr(os, "O_NOFOLLOW", 0))
    except (OSError, ValueError) as exc:
        raise _os_error(exc, f"directory {current}") from exc
    try:
        for name in reversed(missing):
            try:
                os.mkdir(name, 0o700, dir_fd=fd)
            except FileExistsError:
                pass
            except (OSError, ValueError) as exc:
                raise IntegrityError(f"cannot create {name}: {exc}", reason="unreadable") from exc
            child = _open_dir_nofollow(name, dir_fd=fd)
            os.close(fd)
            fd = child
            st = os.fstat(fd)
            if st.st_uid != os.geteuid():
                raise IntegrityError(
                    f"created directory {name} has a foreign owner", reason="owner"
                )
            try:
                os.fchmod(fd, 0o700)
            except OSError as exc:
                raise IntegrityError(f"cannot chmod {name}: {exc}", reason="permissions") from exc
    finally:
        os.close(fd)
    check_cache_root(root, boundary=boundary)
    return root


def secure_tree_perms(path: str) -> None:
    """Enforce 0700 directories and 0600 files in a tree codecell created.

    POSIX only (a no-op elsewhere).  Symlinks are skipped, never followed or
    chmod'ed.  A file that already has the owner-exec bit (venv ``bin``
    entries) becomes 0700 instead of 0600: owner-exec is the one documented
    exception.  Non-regular files are refused without being opened for I/O.

    Raises:
        IntegrityError: ``special`` for a FIFO/socket/device, ``owner`` for an
            entry not owned by the current euid, ``symlink``/``not_directory``
            for a bad root.
    """
    if os.name != "posix":
        return
    root = os.path.normpath(os.fspath(path))
    if not os.path.isabs(root):
        raise ValueError(f"path must be absolute: {path!r}")

    def fix_dir(directory: str) -> None:
        fd = _open_dir_nofollow(directory)
        try:
            st = os.fstat(fd)
            if st.st_uid != os.geteuid():
                raise IntegrityError(f"{directory} has a foreign owner", reason="owner")
            os.fchmod(fd, 0o700)
        except OSError as exc:
            raise IntegrityError(f"cannot chmod {directory}: {exc}", reason="permissions") from exc
        finally:
            os.close(fd)

    def fix_file(full: str) -> None:
        try:
            lst = os.lstat(full)
            if stat.S_ISLNK(lst.st_mode):
                return
            if not stat.S_ISREG(lst.st_mode):
                raise IntegrityError(f"special file refused: {full}", reason="special")
            fd = os.open(full, _O_FILE_FLAGS)
        except IntegrityError:
            raise
        except (OSError, ValueError) as exc:
            raise IntegrityError(f"cannot open {full}: {exc}", reason="unreadable") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise IntegrityError(f"special file refused: {full}", reason="special")
            if st.st_uid != os.geteuid():
                raise IntegrityError(f"{full} has a foreign owner", reason="owner")
            os.fchmod(fd, 0o700 if st.st_mode & stat.S_IXUSR else 0o600)
        except OSError as exc:
            raise IntegrityError(f"cannot chmod {full}: {exc}", reason="permissions") from exc
        finally:
            os.close(fd)

    fix_dir(root)
    for current, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        kept: list[str] = []
        for name in dirnames:
            full_dir = os.path.join(current, name)
            if os.path.islink(full_dir):
                continue
            fix_dir(full_dir)
            kept.append(name)
        dirnames[:] = kept
        for name in filenames:
            fix_file(os.path.join(current, name))


def _is_within(root: str, candidate: str) -> bool:
    try:
        return os.path.commonpath((root, candidate)) == root
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Tree scanning and hashing
# ---------------------------------------------------------------------------

_CHUNK = 1024 * 1024
_MAX_MANIFEST_BYTES = 64 * 1024 * 1024
_EXTERNAL = "external"
_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def _is_stale_tmp_name(name: str) -> bool:
    return name.startswith(".manifest-") and name.endswith(".tmp")


def _os_error(exc: BaseException, what: str) -> IntegrityError:
    """Map an OSError/ValueError raised while inspecting *what* to IntegrityError."""
    if isinstance(exc, ValueError):
        return IntegrityError(f"invalid path for {what}: {exc}", reason="bad_path")
    if isinstance(exc, FileNotFoundError):
        return IntegrityError(f"{what} is missing", reason="missing")
    if isinstance(exc, OSError) and exc.errno == errno.ELOOP:
        return IntegrityError(f"{what} is a symlink", reason="symlink")
    return IntegrityError(f"cannot read {what}: {exc}", reason="unreadable")


def _hash_regular_file(full: str, what: str) -> tuple[str, int]:
    """Return ``(sha256 hex, size)`` of a regular file without following symlinks.

    A symlink, FIFO, socket, or device is refused before it is opened.
    """
    try:
        lst = os.lstat(full)
        if stat.S_ISLNK(lst.st_mode) or _is_windows_reparse_point(lst):
            raise IntegrityError(f"{what} is a symlink", reason="symlink")
        if not stat.S_ISREG(lst.st_mode):
            raise IntegrityError(f"{what} is not a regular file", reason="special")
        fd = os.open(full, _O_FILE_FLAGS | getattr(os, "O_BINARY", 0))
    except IntegrityError:
        raise
    except (OSError, ValueError) as exc:
        raise _os_error(exc, what) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise IntegrityError(f"{what} is not a regular file", reason="special")
        digest = hashlib.sha256()
        size = 0
        while True:
            chunk = os.read(fd, _CHUNK)
            if not chunk:
                break
            size += len(chunk)
            digest.update(chunk)
    except IntegrityError:
        raise
    except (OSError, ValueError) as exc:
        raise _os_error(exc, what) from exc
    finally:
        os.close(fd)
    return digest.hexdigest(), size


def _symlink_repr(rel: str, full: str) -> str:
    """Return the manifest representation of a symlink.

    The relative target text when it is relative and lexically stays inside
    the tree, otherwise the literal ``"external"``.  The check is lexical: it
    does not follow intermediate links.
    """
    try:
        target = os.readlink(full)
    except (OSError, ValueError) as exc:
        raise _os_error(exc, f"symlink {rel}") from exc
    text = os.fsdecode(target)
    if not text or "\x00" in text or "\\" in text or text.startswith("/") or _DRIVE_RE.match(text):
        return _EXTERNAL
    joined = posixpath.normpath(posixpath.join(posixpath.dirname(rel), text))
    if joined == ".." or joined.startswith("../") or joined.startswith("/"):
        return _EXTERNAL
    return "./" + text if text == _EXTERNAL else text


def _scan_tree(root: str, *, skip_manifest: bool = True) -> dict[str, tuple[str, str]]:
    """Map every file and symlink under *root* to ``(kind, full_path)``.

    ``kind`` is ``"file"`` or ``"symlink"``.  Symlinks are never followed.
    Directories are not recorded.  The entry-root ``manifest.json`` and
    entry-root ``.manifest-*.tmp`` non-directories are skipped.  Special files
    (FIFO, socket, device) raise ``special`` without being opened.
    """
    found: dict[str, tuple[str, str]] = {}
    stack: list[tuple[str, str]] = [(root, "")]
    while stack:
        directory, prefix = stack.pop()
        try:
            with os.scandir(directory) as it:
                entries = sorted(it, key=lambda e: e.name)
        except (OSError, ValueError) as exc:
            raise _os_error(exc, f"directory {prefix or '.'}") from exc
        for entry in entries:
            rel = f"{prefix}{entry.name}"
            try:
                st = entry.stat(follow_symlinks=False)
            except (OSError, ValueError) as exc:
                raise _os_error(exc, rel) from exc
            is_link = stat.S_ISLNK(st.st_mode) or _is_windows_reparse_point(st)
            is_dir = stat.S_ISDIR(st.st_mode) and not is_link
            if (
                skip_manifest
                and not prefix
                and (
                    entry.name == MANIFEST_NAME or (_is_stale_tmp_name(entry.name) and not is_dir)
                )
            ):
                continue
            if is_link:
                found[rel] = ("symlink", entry.path)
            elif is_dir:
                stack.append((entry.path, rel + "/"))
            elif stat.S_ISREG(st.st_mode):
                found[rel] = ("file", entry.path)
            else:
                raise IntegrityError(f"special file in tree: {rel}", reason="special")
    return found


def _tree_records(root: str, scan: Mapping[str, tuple[str, str]]) -> list[dict[str, object]]:
    """Hash *scan* and return canonical records sorted by path."""
    records: list[dict[str, object]] = []
    for rel in sorted(scan):
        kind, full = scan[rel]
        if kind == "symlink":
            records.append({"path": rel, "symlink": _symlink_repr(rel, full)})
        else:
            sha, size = _hash_regular_file(full, rel)
            records.append({"path": rel, "sha256": sha, "size": size})
    return records


# ---------------------------------------------------------------------------
# Canonical entry manifest
# ---------------------------------------------------------------------------

_RESERVED_EXTRA = frozenset({"format", "created", "last_used", "key", "files"})


def _validate_manifest_rel(rel: object) -> str:
    """Validate an entry-relative POSIX path from a manifest record."""
    if not isinstance(rel, str) or not rel:
        raise IntegrityError("manifest path must be a non-empty string", reason="bad_manifest")
    if "\x00" in rel or "\\" in rel or rel.startswith("/"):
        raise IntegrityError(
            f"manifest path is not entry-relative POSIX: {rel!r}", reason="bad_manifest"
        )
    parts = rel.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise IntegrityError(f"manifest path escapes the entry: {rel!r}", reason="bad_manifest")
    if any(":" in part for part in parts):
        raise IntegrityError(f"manifest path contains ':': {rel!r}", reason="bad_manifest")
    if len(parts) == 1 and (rel == MANIFEST_NAME or _is_stale_tmp_name(rel)):
        raise IntegrityError(f"manifest must not list {rel!r}", reason="bad_manifest")
    return rel


def _validate_symlink_text(rel: str, text: object) -> str:
    if not isinstance(text, str) or not text:
        raise IntegrityError(f"symlink record for {rel!r} needs text", reason="bad_manifest")
    if text == _EXTERNAL:
        return text
    if "\x00" in text or "\\" in text or text.startswith("/") or _DRIVE_RE.match(text):
        raise IntegrityError(
            f"symlink target text is not relative: {rel!r}", reason="bad_manifest"
        )
    joined = posixpath.normpath(posixpath.join(posixpath.dirname(rel), text))
    if joined == ".." or joined.startswith("../"):
        raise IntegrityError(f"symlink target escapes the entry: {rel!r}", reason="bad_manifest")
    return text


def _is_finite_number(value: object) -> bool:
    return not isinstance(value, bool) and isinstance(value, (int, float)) and math.isfinite(value)


def _reject_constant(name: str) -> object:
    raise ValueError(f"non-finite number in manifest: {name}")


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key in manifest: {key!r}")
        result[key] = value
    return result


def _validate_manifest(raw: object) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise IntegrityError("manifest must be a JSON object", reason="bad_manifest")
    data = cast("dict[str, Any]", raw)
    if type(data.get("format")) is not int or data["format"] != MANIFEST_FORMAT:
        raise IntegrityError(f"manifest format must be {MANIFEST_FORMAT}", reason="bad_manifest")
    for field in ("created", "last_used"):
        if not _is_finite_number(data.get(field)):
            raise IntegrityError(
                f"manifest {field} must be a finite number", reason="bad_manifest"
            )
    if not isinstance(data.get("key"), str):
        raise IntegrityError("manifest key must be a string", reason="bad_manifest")
    files = data.get("files")
    if not isinstance(files, list):
        raise IntegrityError("manifest files must be a list", reason="bad_manifest")
    seen: set[str] = set()
    previous: str | None = None
    for record in files:
        if not isinstance(record, dict):
            raise IntegrityError("manifest file record must be an object", reason="bad_manifest")
        rel = _validate_manifest_rel(record.get("path"))
        if rel in seen:
            raise IntegrityError(f"duplicate manifest path: {rel!r}", reason="bad_manifest")
        if previous is not None and rel < previous:
            raise IntegrityError("manifest files are not sorted by path", reason="bad_manifest")
        seen.add(rel)
        previous = rel
        keys = set(record)
        if keys == {"path", "sha256", "size"}:
            sha = record["sha256"]
            size = record["size"]
            if not (isinstance(sha, str) and len(sha) == 64 and all(c in _HEX_LOWER for c in sha)):
                raise IntegrityError(
                    f"digest for {rel!r} is not 64 lowercase hex", reason="bad_manifest"
                )
            if isinstance(size, bool) or not isinstance(size, int) or size < 0:
                raise IntegrityError(
                    f"size for {rel!r} must be a non-negative int", reason="bad_manifest"
                )
        elif keys == {"path", "symlink"}:
            _validate_symlink_text(rel, record["symlink"])
        else:
            raise IntegrityError(
                f"manifest record for {rel!r} has unexpected keys: {sorted(keys)}",
                reason="bad_manifest",
            )
    return data


def read_entry_manifest(path: str) -> dict[str, Any]:
    """Read and strictly validate ``<path>/manifest.json``.

    Rejects non-finite numbers (NaN/Infinity), duplicate JSON keys, duplicate
    or unsorted record paths, absolute/``..``/NUL/backslash/drive-letter/``:``
    paths, a symlinked or non-regular ``manifest.json``, and unknown record
    shapes.  Extra top-level keys are allowed and returned.

    Raises:
        IntegrityError: ``missing``, ``symlink``, ``special``, ``unreadable``,
            or ``bad_manifest``.
    """
    root = os.fspath(path)
    manifest_path = os.path.join(root, MANIFEST_NAME)
    try:
        lst = os.lstat(manifest_path)
        if stat.S_ISLNK(lst.st_mode) or _is_windows_reparse_point(lst):
            raise IntegrityError("manifest.json must not be a symlink", reason="symlink")
        if not stat.S_ISREG(lst.st_mode):
            raise IntegrityError("manifest.json is not a regular file", reason="bad_manifest")
        fd = os.open(manifest_path, _O_FILE_FLAGS | getattr(os, "O_BINARY", 0))
    except IntegrityError:
        raise
    except (OSError, ValueError) as exc:
        raise _os_error(exc, "manifest.json") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_MANIFEST_BYTES:
            raise IntegrityError(
                "manifest.json is not a bounded regular file", reason="bad_manifest"
            )
        with os.fdopen(fd, "rb", closefd=False) as handle:
            raw = handle.read(_MAX_MANIFEST_BYTES + 1)
    except IntegrityError:
        raise
    except (OSError, ValueError) as exc:
        raise _os_error(exc, "manifest.json") from exc
    finally:
        os.close(fd)
    try:
        data = json.loads(
            raw.decode("utf-8"),
            parse_constant=_reject_constant,
            object_pairs_hook=_no_duplicate_keys,
        )
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise IntegrityError(
            f"manifest.json is not valid JSON: {exc}", reason="bad_manifest"
        ) from exc
    return _validate_manifest(data)


def _check_entry_root(root: str) -> None:
    try:
        lst = os.lstat(root)
    except (OSError, ValueError) as exc:
        raise _os_error(exc, f"cache entry {root!r}") from exc
    if stat.S_ISLNK(lst.st_mode) or _is_windows_reparse_point(lst):
        raise IntegrityError(f"cache entry root must not be a symlink: {root}", reason="symlink")
    if not stat.S_ISDIR(lst.st_mode):
        raise IntegrityError(f"cache entry is not a directory: {root}", reason="not_directory")


def _write_manifest_atomic(root: str, manifest: Mapping[str, object]) -> None:
    try:
        payload = json.dumps(manifest, sort_keys=True, indent=1, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"manifest is not JSON-serialisable: {exc}") from exc
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=".manifest-", suffix=".tmp", dir=root)
    except (OSError, ValueError) as exc:
        raise _os_error(exc, "manifest temp file") from exc
    try:
        with os.fdopen(fd, "wb") as handle:
            if os.name == "posix":
                os.fchmod(handle.fileno(), 0o600)
            handle.write(payload.encode("utf-8") + b"\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, os.path.join(root, MANIFEST_NAME))
    except BaseException as exc:
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
        if isinstance(exc, OSError):
            raise _os_error(exc, "manifest.json") from exc
        raise


def _remove_stale_tmp(root: str) -> None:
    try:
        names = os.listdir(root)
    except (OSError, ValueError) as exc:
        raise _os_error(exc, f"cache entry {root!r}") from exc
    for name in names:
        if not _is_stale_tmp_name(name):
            continue
        full = os.path.join(root, name)
        try:
            st = os.lstat(full)
            if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                continue
            os.unlink(full)
        except OSError as exc:
            raise _os_error(exc, f"stale temp file {name}") from exc


def write_entry_manifest(
    path: str, *, key: str = "", extra: Mapping[str, object] | None = None
) -> dict[str, Any]:
    """Hash the tree under *path* and write ``manifest.json`` atomically.

    Writes the canonical format described in the module docstring: ``format``,
    ``created`` and ``last_used`` (both ``time.time()`` now), ``key``, the
    deep-copied *extra* keys, and the sorted ``files`` list.  Stale
    ``.manifest-*.tmp`` files in the entry root are removed first.  The
    manifest is written as a 0600 temp file in the entry directory, fsynced,
    and moved with ``os.replace``.  Call it only after provisioning (including
    any pre-compile) is finished, because bytecode is hashed too.

    *extra* must be a mapping with string keys and JSON values (finite
    numbers only); it may not contain ``format``, ``created``, ``last_used``,
    ``key`` or ``files``.  It is deep-copied through a JSON round trip, so
    tuples become lists.

    Raises:
        ValueError: On a bad *key* or *extra*.
        IntegrityError: On an unsafe or unreadable entry tree.
    """
    if not isinstance(key, str):
        raise ValueError("key must be a string")
    extra_copy: dict[str, Any] = {}
    if extra is not None:
        if not isinstance(extra, Mapping):
            raise ValueError("extra must be a mapping or None")
        if not all(isinstance(k, str) for k in extra):
            raise ValueError("extra keys must be strings")
        reserved = _RESERVED_EXTRA & set(extra)
        if reserved:
            raise ValueError(f"extra must not provide {sorted(reserved)}; they are computed")
        try:
            extra_copy = json.loads(json.dumps(dict(extra), allow_nan=False))
        except (TypeError, ValueError, RecursionError) as exc:
            raise ValueError(f"extra must hold finite JSON values: {exc}") from exc
    root = os.fspath(path)
    _check_entry_root(root)
    _remove_stale_tmp(root)
    scan = _scan_tree(root)
    records = _tree_records(root, scan)
    for record in records:
        _validate_manifest_rel(record["path"])
    now = time.time()
    manifest: dict[str, Any] = {
        **extra_copy,
        "format": MANIFEST_FORMAT,
        "created": now,
        "last_used": now,
        "key": key,
        "files": records,
    }
    _write_manifest_atomic(root, manifest)
    return manifest


def touch_entry_manifest(path: str, now: float) -> dict[str, Any]:
    """Set ``last_used`` to *now* and rewrite the manifest atomically.

    The manifest is read with the strict reader first, so a malformed or
    symlinked manifest is refused rather than rewritten.  The ``files`` list
    is kept as written; this does not re-hash anything.

    Raises:
        ValueError: When *now* is not a finite non-negative number.
        IntegrityError: As :func:`read_entry_manifest`.
    """
    if not _is_finite_number(now) or now < 0:
        raise ValueError(f"now must be a finite non-negative number, got {now!r}")
    root = os.fspath(path)
    manifest = read_entry_manifest(root)
    manifest["last_used"] = float(now)
    _write_manifest_atomic(root, manifest)
    return manifest


def verify_cache_entry(path: str) -> None:
    """Verify a cache entry against its manifest with exact set equality.

    Refuses a symlinked or non-directory entry root.  Every file and symlink
    in the tree (including bytecode; only the entry-root ``manifest.json`` and
    ``.manifest-*.tmp`` leftovers are ignored) must be listed, and every
    listed record must exist with the same kind.  Files are re-hashed and
    their size compared; symlinks are re-read with ``readlink`` and compared
    in the manifest representation (relative text or ``external``).  Symlinks
    are never followed.  A listed ``external`` symlink is accepted whatever it
    points to outside the entry: the manifest cannot pin an external target.
    FIFOs, sockets and devices are refused without being opened.  Every
    OSError/ValueError is converted to :class:`IntegrityError`.

    Verification is point-in-time; a same-uid process can modify files after
    it returns.

    Raises:
        IntegrityError: ``.reason`` is one of ``missing``, ``mismatch``,
            ``unlisted``, ``symlink``, ``special``, ``not_directory``,
            ``bad_manifest``, ``bad_path``, or ``unreadable``.
    """
    root = os.fspath(path)
    _check_entry_root(root)
    manifest = read_entry_manifest(root)
    listed: dict[str, dict[str, Any]] = {r["path"]: r for r in manifest["files"]}
    scan = _scan_tree(root)
    for rel in sorted(listed):
        if rel not in scan:
            raise IntegrityError(f"listed cache entry path is missing: {rel}", reason="missing")
    for rel in sorted(scan):
        if rel not in listed:
            reason = "symlink" if scan[rel][0] == "symlink" else "unlisted"
            raise IntegrityError(f"unlisted path in cache entry: {rel}", reason=reason)
    for rel in sorted(listed):
        record = listed[rel]
        kind, full = scan[rel]
        if "symlink" in record:
            if kind != "symlink" or _symlink_repr(rel, full) != record["symlink"]:
                raise IntegrityError(f"symlink changed in cache entry: {rel}", reason="symlink")
            continue
        if kind == "symlink":
            raise IntegrityError(f"listed file is now a symlink: {rel}", reason="symlink")
        actual, size = _hash_regular_file(full, rel)
        if size != record["size"] or not hmac.compare_digest(actual, record["sha256"]):
            raise IntegrityError(f"hash mismatch for cache entry file: {rel}", reason="mismatch")


# ---------------------------------------------------------------------------
# Installed codecell verification
# ---------------------------------------------------------------------------


class VerifyState(enum.Enum):
    """Outcome of :func:`verify_codecell_files` when it does not raise."""

    VERIFIED = "verified"
    UNVERIFIABLE = "unverifiable"


VERIFIED = VerifyState.VERIFIED
UNVERIFIABLE = VerifyState.UNVERIFIABLE


def _package_dir() -> str:
    """Return the real directory of the imported ``codecell`` package."""
    module = sys.modules.get("codecell")
    if module is None:
        import codecell as module  # noqa: PLC0415
    module_file = getattr(module, "__file__", None)
    if not module_file:
        return ""
    return os.path.realpath(os.path.dirname(module_file))


def _read_codecell_record() -> tuple[str, str] | None:
    """Return ``(site_root, RECORD_text)`` for the installed codecell, if any."""
    try:
        dist = importlib.metadata.distribution("codecell")
    except importlib.metadata.PackageNotFoundError:
        return None
    try:
        root = str(dist.locate_file(""))
        record = dist.read_text("RECORD")
    except (AttributeError, OSError, ValueError):
        return None
    if record is None:
        return None
    return root, record


def _parse_record_row(row: list[str]) -> tuple[str, bytes | None]:
    """Return ``(path, sha256 digest or None)`` for one ``codecell/`` RECORD row."""
    rel = row[0]
    parts = rel.split("/")
    if any(part in ("", ".", "..") for part in parts) or "\\" in rel or "\x00" in rel:
        raise IntegrityError(f"malformed codecell path in RECORD: {rel!r}", reason="bad_manifest")
    if any(":" in part for part in parts):
        raise IntegrityError(f"malformed codecell path in RECORD: {rel!r}", reason="bad_manifest")
    if len(row) < 3:
        raise IntegrityError(f"malformed RECORD row for {rel}", reason="bad_manifest")
    digest_field = row[1]
    if not digest_field:
        return rel, None
    if not digest_field.startswith("sha256="):
        raise IntegrityError(
            f"unsupported digest for {rel}: {digest_field!r}", reason="bad_manifest"
        )
    encoded = digest_field[len("sha256=") :]
    try:
        expected = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    except (binascii.Error, ValueError) as exc:
        raise IntegrityError(f"malformed RECORD digest for {rel}", reason="bad_manifest") from exc
    if len(expected) != hashlib.sha256().digest_size:
        raise IntegrityError(f"malformed RECORD digest length for {rel}", reason="bad_manifest")
    return rel, expected


def _is_bytecode_rel(rel: str) -> bool:
    return rel.endswith(".pyc") and "__pycache__" in rel.split("/")[:-1]


def verify_codecell_files(
    *, allow_unverified: bool = False, tolerate_bytecode: bool = True
) -> VerifyState:
    """Verify the imported ``codecell`` package against its wheel ``RECORD``.

    The distribution's ``codecell`` directory must have the same realpath as
    the directory of the imported ``codecell`` package; otherwise some other
    copy would be verified and the state is :data:`UNVERIFIABLE`.  The state
    is also :data:`UNVERIFIABLE` when no ``RECORD`` is available, the install
    is editable or a source tree, or ``RECORD`` has no ``codecell/`` rows.
    ``UNVERIFIABLE`` raises ``IntegrityError(reason="unverifiable")`` unless
    ``allow_unverified=True``.

    Every ``codecell/`` row in ``RECORD`` is checked (all file types, hashed
    with SHA-256; a hash-less row is accepted only for ``__pycache__/*.pyc``).
    Files present under the package directory but absent from ``RECORD`` are
    refused (``unlisted``), except bytecode under ``__pycache__``, which
    Python writes when ``PYTHONDONTWRITEBYTECODE`` is unset.  Such unlisted
    bytecode is tolerated when ``tolerate_bytecode=True`` (the default, since
    a running process creates it) and refused with reason
    ``unlisted_bytecode`` otherwise.  Symlinks inside the package are refused.

    This is detection, not prevention: an attacker who rewrites both a module
    and ``RECORD`` defeats it.  ``_deps_runtime`` calls it before dependency
    provisioning with ``allow_unverified=True`` so source installs warn.

    Raises:
        IntegrityError: ``missing``, ``mismatch``, ``symlink``, ``special``,
            ``unlisted``, ``unlisted_bytecode``, ``bad_manifest``,
            ``unreadable`` or ``unverifiable``.
    """

    def unverifiable(why: str) -> VerifyState:
        if allow_unverified:
            return UNVERIFIABLE
        raise IntegrityError(f"codecell files cannot be verified: {why}", reason="unverifiable")

    loaded = _read_codecell_record()
    if loaded is None:
        return unverifiable("no installed distribution RECORD")
    root, record_text = loaded
    pkg_real = _package_dir()
    try:
        dist_pkg_real = os.path.realpath(os.path.join(root, "codecell"))
    except (OSError, ValueError):
        return unverifiable("distribution location is unreadable")
    if not pkg_real or os.path.normcase(dist_pkg_real) != os.path.normcase(pkg_real):
        return unverifiable("distribution does not own the imported codecell package")
    try:
        rows = list(csv.reader(io.StringIO(record_text, newline="")))
    except csv.Error as exc:
        raise IntegrityError(f"malformed RECORD: {exc}", reason="bad_manifest") from exc
    listed: dict[str, bytes | None] = {}
    for row in rows:
        if not row or not row[0].startswith("codecell/"):
            continue
        rel, expected = _parse_record_row(row)
        if rel in listed:
            raise IntegrityError(f"duplicate RECORD row for {rel}", reason="bad_manifest")
        listed[rel] = expected
    if not listed:
        return unverifiable("RECORD lists no codecell files")

    for rel in sorted(listed):
        expected = listed[rel]
        sub = rel[len("codecell/") :]
        full = os.path.join(pkg_real, *sub.split("/"))
        parent = os.path.dirname(full)
        if os.path.normcase(os.path.realpath(parent)) != os.path.normcase(parent):
            raise IntegrityError(f"codecell path crosses a symlink: {rel}", reason="symlink")
        if expected is None:
            if not _is_bytecode_rel(rel):
                raise IntegrityError(f"RECORD row for {rel} has no digest", reason="bad_manifest")
            continue
        actual, _size = _hash_regular_file(full, rel)
        if not hmac.compare_digest(bytes.fromhex(actual), expected):
            raise IntegrityError(f"hash mismatch for codecell file: {rel}", reason="mismatch")

    for sub, (kind, _full) in sorted(_scan_tree(pkg_real, skip_manifest=False).items()):
        rel = f"codecell/{sub}"
        if rel in listed:
            continue
        if kind == "symlink":
            raise IntegrityError(f"unlisted symlink in codecell package: {rel}", reason="symlink")
        if _is_bytecode_rel(rel):
            if tolerate_bytecode:
                continue
            raise IntegrityError(
                f"unlisted bytecode in codecell package: {rel}", reason="unlisted_bytecode"
            )
        raise IntegrityError(f"unlisted file in codecell package: {rel}", reason="unlisted")
    return VERIFIED
