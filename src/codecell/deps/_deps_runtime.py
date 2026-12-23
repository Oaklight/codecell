"""Glue between the dependency-environment modules and the public runtime API.

This module owns the process-wide, deployment-time configuration and the
cache-side manifest index that makes dependency provisioning repeatable
offline without a network call.

Configuration
-------------

``configure_dependencies(**overrides)`` calls
:func:`codecell.deps._deps_integrity.load_config` once and seals the resulting
:class:`~codecell.deps._deps_types.DepsConfig` for the life of the process.  A
second call raises :class:`ConfigurationSealedError` (both a
``DependencyError`` and a ``RuntimeError``).  If no call is made, the first
dependency operation calls ``load_config()`` with no overrides once.  Later
environment-variable changes therefore have no effect.

Manifest index
--------------

For each caller manifest the cache keeps
``<cache_root>/manifests/<key>.json`` where ``<key>`` is the SHA-256 of the
normalised manifest text, kind, extra, and the running interpreter's
implementation, version, platform, ABI/SOABI, libc, free-threaded flag, and
PyPy ABI facts.  The file records the serialized
:class:`~codecell.deps._deps_types.ResolvedSet` plus ``created`` and ``last_used``
timestamps and obeys the same idle and absolute TTLs as cached environments
(``entry_idle_ttl`` / ``cache_ttl``).  Online resolution writes it atomically
after a lease is obtained, preserving the existing ``created`` timestamp when
a valid entry for the same key is rewritten; offline lookups read it, ignore
and remove expired, oversized, deeply nested, or malformed entries, and lease
the cached environment without any network attempt.  A configured local
wheelhouse is used as the offline fallback when the index has no entry; a
wheelhouse resolution failure raises :class:`~codecell.deps._deps_types.OfflineMiss`
with the resolution error as its cause.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import stat
import tempfile
import threading
import time
import warnings
from typing import Any, TypeGuard, cast

from . import _deps_env as _deps_env_module
from . import _deps_integrity as _deps_integrity_module
from . import _deps_manifest as _deps_manifest_module
from ._deps_describe import (
    _validate_max_chars,
)
from ._deps_describe import (
    describe_environment as _describe_environment,
)
from ._deps_describe import (
    describe_for_tool_description as _describe_for_tool_description,
)
from ._deps_env import EnvironmentCache, Lease, default_cache_root
from ._deps_integrity import (
    MANIFEST_INDEX_MAX_BYTES,
    MAX_SAFE_JSON_INT,
    UNVERIFIABLE,
    finite_json_number,
    load_config,
    read_regular_json_file,
    secure_mkdir,
    verify_codecell_files,
)
from ._deps_manifest import _normalize_extra, parse_manifest, resolve
from ._deps_types import (
    DependencyError,
    DepsConfig,
    OfflineMiss,
    Requirement,
    ResolutionError,
    ResolvedSet,
    ResolvedWheel,
)

__all__ = [
    "ConfigurationSealedError",
    "configure_dependencies",
    "describe_environment",
    "describe_for_tool_description",
    "get_dependency_config",
]

_MANIFEST_INDEX_FORMAT = 1
_MANIFEST_INDEX_DIR = "manifests"
_MANIFEST_INDEX_PREFIX = ".manifest-"
_MAX_INDEX_BYTES = MANIFEST_INDEX_MAX_BYTES
_MAX_SAFE_INDEX_INT = MAX_SAFE_JSON_INT

_IMPORTED_ENVIRONMENT_CACHE = EnvironmentCache
_IMPORTED_LOAD_CONFIG = load_config
_IMPORTED_VERIFY_CODECELL_FILES = verify_codecell_files
_IMPORTED_RESOLVE = resolve

_CONFIG_LOCK = threading.Lock()
_WARN_LOCK = threading.Lock()
_CONFIG: DepsConfig | None = None
_UNVERIFIABLE_WARNED = False


class ConfigurationSealedError(DependencyError, RuntimeError):
    """Dependency configuration was already set in this process."""

    def __init__(self, message: str) -> None:
        super().__init__(message, reason="config-sealed")


def configure_dependencies(**overrides: object) -> DepsConfig:
    """Configure dependency environments once for this process.

    Args:
        **overrides: Configuration values passed to
            :func:`codecell.deps._deps_integrity.load_config`.  Explicit values
            override ``CODECELL_*`` environment variables.

    Returns:
        The sealed, validated :class:`DepsConfig`.

    Raises:
        ConfigurationSealedError: When called a second time.  The error is
            both a :class:`DependencyError` and a ``RuntimeError``.
        ValueError: When a value is invalid or settings conflict.
    """
    global _CONFIG
    with _CONFIG_LOCK:
        if _CONFIG is not None:
            raise ConfigurationSealedError(
                "dependency configuration is already set in this process; "
                "configure_dependencies() may be called only once"
            )
        config = _load_config(overrides)
        _CONFIG = config
        return config


def _load_config(overrides: dict[str, object]) -> DepsConfig:
    loader: Any = load_config
    if loader is _IMPORTED_LOAD_CONFIG:
        loader = _deps_integrity_module.load_config
    return loader(**overrides)


def _resolve(*args: Any, **kwargs: Any) -> ResolvedSet:
    resolver: Any = resolve
    if resolver is _IMPORTED_RESOLVE:
        resolver = _deps_manifest_module.resolve
    return resolver(*args, **kwargs)


def _environment_cache(config: DepsConfig) -> EnvironmentCache:
    factory: Any = EnvironmentCache
    if factory is _IMPORTED_ENVIRONMENT_CACHE:
        factory = _deps_env_module.EnvironmentCache
    return factory(config)


def get_dependency_config() -> DepsConfig:
    """Return the sealed dependency configuration.

    If :func:`configure_dependencies` was never called, this performs the
    single default ``load_config()`` call (no overrides) and seals the
    result.  Environment-variable changes after that point are ignored.
    """
    global _CONFIG
    with _CONFIG_LOCK:
        if _CONFIG is None:
            _CONFIG = _load_config({})
        return _CONFIG


def _reset_for_tests() -> None:
    """Clear the sealed configuration and warn-once state (tests only)."""
    global _CONFIG, _UNVERIFIABLE_WARNED
    with _CONFIG_LOCK:
        _CONFIG = None
    with _WARN_LOCK:
        _UNVERIFIABLE_WARNED = False


def _has_dependencies(dependencies: object) -> bool:
    return dependencies is not None and dependencies != ""


def parse_dependency_manifest(
    dependencies: str, *, kind: str = "requirements", extra: str | None = None
) -> tuple[Requirement, ...]:
    """Validate and parse a caller manifest without resolving or installing."""
    if not isinstance(dependencies, str):
        raise TypeError("dependencies must be a str or None")
    return parse_manifest(dependencies, kind=kind, extra=extra)


def _cache_root(config: DepsConfig) -> str:
    root = config.cache_dir if config.cache_dir else default_cache_root()
    return os.path.abspath(os.path.expanduser(root))


def _normalised_manifest_text(text: str) -> str:
    normalised = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = [line.rstrip() for line in normalised.split("\n")]
    return "\n".join(lines).strip()


def _normalised_extra(extra: str | None) -> str:
    if extra is None:
        return ""
    try:
        return _normalize_extra(extra)
    except (TypeError, ValueError):
        return str(extra).strip()


def _manifest_index_identity(text: str, kind: str, extra: str | None) -> dict[str, object]:
    runtime = _deps_env_module._runtime_key_inputs()
    identity: dict[str, object] = {
        "format": _MANIFEST_INDEX_FORMAT,
        "manifest": _normalised_manifest_text(text),
        "kind": kind,
        "extra": _normalised_extra(extra),
    }
    defaults: dict[str, object] = {"free_threaded": False}
    for field in (
        "python",
        "implementation",
        "platform",
        "abi",
        "libc",
        "free_threaded",
        "pypy_abi",
    ):
        identity[field] = runtime.get(field, defaults.get(field, ""))
    return identity


def _manifest_index_path(config: DepsConfig, text: str, kind: str, extra: str | None) -> str:
    identity = _manifest_index_identity(text, kind, extra)
    blob = json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )
    key = hashlib.sha256(blob).hexdigest()
    return os.path.join(_cache_root(config), _MANIFEST_INDEX_DIR, f"{key}.json")


def _is_number(value: object) -> TypeGuard[int | float]:
    return finite_json_number(value) is not None


def _resolved_to_payload(
    resolved: ResolvedSet, *, created: float, last_used: float
) -> dict[str, object]:
    return {
        "format": _MANIFEST_INDEX_FORMAT,
        "version": 1,
        "created": created,
        "last_used": last_used,
        "python": resolved.python,
        "implementation": resolved.implementation,
        "platform": resolved.platform,
        "requirements": [
            {
                "name": req.name,
                "extras": list(req.extras),
                "specifier": req.specifier,
                "marker": req.marker,
                "hashes": list(req.hashes),
            }
            for req in resolved.requirements
        ],
        "wheels": [
            {
                "name": wheel.name,
                "version": wheel.version,
                "filename": wheel.filename,
                "sha256": wheel.sha256,
                "size": wheel.size,
                "url": wheel.url,
            }
            for wheel in resolved.wheels
        ],
    }


def _string_list(value: object) -> list[str] | None:
    if not isinstance(value, list):
        return None
    result: list[str] = []
    for item in value:
        if not isinstance(item, str):
            return None
        result.append(item)
    return result


def _resolved_from_payload(data: dict[str, Any]) -> ResolvedSet | None:
    if data.get("format") != _MANIFEST_INDEX_FORMAT:
        return None
    python = data.get("python")
    implementation = data.get("implementation")
    resolved_platform = data.get("platform")
    if not (
        isinstance(python, str)
        and isinstance(implementation, str)
        and isinstance(resolved_platform, str)
    ):
        return None
    raw_requirements = data.get("requirements", [])
    raw_wheels = data.get("wheels")
    if not isinstance(raw_requirements, list) or not isinstance(raw_wheels, list):
        return None
    requirements: list[Requirement] = []
    for item in raw_requirements:
        if not isinstance(item, dict):
            return None
        name = item.get("name")
        extras = _string_list(item.get("extras", []))
        specifier = item.get("specifier", "")
        marker = item.get("marker", "")
        hashes = _string_list(item.get("hashes", []))
        if (
            not isinstance(name, str)
            or not isinstance(specifier, str)
            or not isinstance(marker, str)
            or extras is None
            or hashes is None
        ):
            return None
        requirements.append(
            Requirement(
                name=name,
                extras=tuple(extras),
                specifier=specifier,
                marker=marker,
                hashes=tuple(hashes),
            )
        )
    wheels: list[ResolvedWheel] = []
    for item in raw_wheels:
        if not isinstance(item, dict):
            return None
        name = item.get("name")
        version = item.get("version")
        filename = item.get("filename")
        sha256 = item.get("sha256", "")
        size = item.get("size", 0)
        url = item.get("url", "")
        if not (
            isinstance(name, str)
            and isinstance(version, str)
            and isinstance(filename, str)
            and isinstance(sha256, str)
            and isinstance(url, str)
            and isinstance(size, int)
            and not isinstance(size, bool)
            and 0 <= size <= _MAX_SAFE_INDEX_INT
        ):
            return None
        wheels.append(
            ResolvedWheel(
                name=name,
                version=version,
                filename=filename,
                sha256=sha256,
                size=size,
                url=url,
            )
        )
    return ResolvedSet(
        python=python,
        implementation=implementation,
        platform=resolved_platform,
        requirements=tuple(requirements),
        wheels=tuple(wheels),
    )


def _read_json_file(path: str) -> object | None:
    """Read a bounded regular manifest-index JSON file; ``None`` when malformed."""
    return read_regular_json_file(path, max_bytes=_MAX_INDEX_BYTES)


def _unlink_regular(path: str) -> None:
    try:
        info = os.lstat(path)
    except OSError:
        return
    if not stat.S_ISREG(info.st_mode):
        return
    with contextlib.suppress(OSError):
        os.unlink(path)


def _load_manifest_index(
    config: DepsConfig, path: str, *, now: float | None = None
) -> tuple[ResolvedSet, dict[str, Any]] | None:
    raw = _read_json_file(path)
    if not isinstance(raw, dict):
        if os.path.lexists(path):
            _unlink_regular(path)
        return None
    data = cast("dict[str, Any]", raw)
    created = finite_json_number(data.get("created"))
    last_used = finite_json_number(data.get("last_used"))
    if created is None or last_used is None:
        _unlink_regular(path)
        return None
    current = time.time() if now is None else now
    if (current - last_used) > config.entry_idle_ttl or (current - created) > config.cache_ttl:
        _unlink_regular(path)
        return None
    resolved = _resolved_from_payload(data)
    if resolved is None:
        _unlink_regular(path)
        return None
    return resolved, data


def _write_manifest_index(
    config: DepsConfig,
    path: str,
    resolved: ResolvedSet,
    *,
    created: float | None = None,
    now: float | None = None,
) -> None:
    root = _cache_root(config)
    manifests_dir = os.path.dirname(path)
    current = time.time() if now is None else now
    created_value = current if created is None else created
    payload = _resolved_to_payload(resolved, created=created_value, last_used=current)
    try:
        raw = (
            json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
        ).encode("utf-8")
    except (TypeError, ValueError, OverflowError, RecursionError) as exc:
        raise DependencyError(
            f"cannot encode dependency manifest index {path}: {exc}",
            reason="manifest-index-failed",
        ) from exc
    if len(raw) > _MAX_INDEX_BYTES:
        raise DependencyError(
            f"dependency manifest index {path} is {len(raw)} bytes, "
            f"limit is {_MAX_INDEX_BYTES} bytes",
            reason="manifest-index-too-large",
        )
    fd = -1
    tmp_path: str | None = None
    try:
        secure_mkdir(root)
        secure_mkdir(manifests_dir)
        fd, tmp_path = tempfile.mkstemp(
            prefix=_MANIFEST_INDEX_PREFIX, suffix=".tmp", dir=manifests_dir
        )
        if os.name == "posix":
            with contextlib.suppress(OSError):
                os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    except DependencyError:
        raise
    except (OSError, ValueError) as exc:
        raise DependencyError(
            f"cannot update dependency manifest index {path}: {exc}",
            reason="manifest-index-failed",
        ) from exc
    finally:
        if fd != -1:
            with contextlib.suppress(OSError):
                os.close(fd)
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)


def _touch_manifest_index(
    config: DepsConfig,
    path: str,
    resolved: ResolvedSet,
    *,
    created: float,
    now: float | None = None,
) -> None:
    with contextlib.suppress(DependencyError, OSError):
        _write_manifest_index(config, path, resolved, created=created, now=now)


def _verify_runtime_integrity() -> None:
    checker: Any = verify_codecell_files
    if checker is _IMPORTED_VERIFY_CODECELL_FILES:
        checker = _deps_integrity_module.verify_codecell_files
    state = checker(allow_unverified=True)
    if state == UNVERIFIABLE:
        global _UNVERIFIABLE_WARNED
        with _WARN_LOCK:
            if _UNVERIFIABLE_WARNED:
                return
            _UNVERIFIABLE_WARNED = True
        warnings.warn(
            "codecell package files cannot be verified against a wheel RECORD "
            "(editable or source install); continuing with dependency provisioning "
            "(this warning is emitted once per process)",
            RuntimeWarning,
            stacklevel=3,
        )


def _resolve_offline_wheelhouse(
    requirements: tuple[Requirement, ...], config: DepsConfig
) -> ResolvedSet:
    """Resolve from the local wheelhouse, mapping a miss to ``OfflineMiss``."""
    try:
        return _resolve(
            requirements,
            index_url=config.index_url,
            budgets=config.budgets,
            offline_wheelhouse=config.wheelhouse,
        )
    except ResolutionError as exc:
        raise OfflineMiss(
            f"offline mode: local wheelhouse cannot satisfy the manifest: {exc}",
            reason="offline-miss",
        ) from exc


def lease_dependency_environment(
    dependencies: str,
    *,
    kind: str = "requirements",
    extra: str | None = None,
    requirements: tuple[Requirement, ...] | None = None,
) -> Lease:
    """Resolve, provision or reuse an environment and return its lease.

    The caller owns the returned lease and must release it in a ``finally``
    block.  Integrity verification of the imported codecell files runs on
    each call and fails closed on a mismatch; an editable or source install
    (state ``UNVERIFIABLE``) emits one ``RuntimeWarning`` per process
    (attributed to the caller at ``stacklevel=3``) and continues.
    """
    config = get_dependency_config()
    if requirements is None:
        requirements = parse_dependency_manifest(dependencies, kind=kind, extra=extra)
    _verify_runtime_integrity()
    cache = _environment_cache(config)
    path = _manifest_index_path(config, dependencies, kind, extra)
    if config.offline:
        entry = _load_manifest_index(config, path)
        if entry is not None:
            resolved, data = entry
            lease = cache.lease_for(resolved)
            _touch_manifest_index(
                config,
                path,
                resolved,
                created=float(data["created"]),
            )
            return lease
        if config.wheelhouse:
            resolved = _resolve_offline_wheelhouse(requirements, config)
            lease = cache.lease_for(resolved)
            try:
                _write_manifest_index(config, path, resolved)
            except BaseException:
                lease.release()
                raise
            return lease
        raise OfflineMiss(
            "offline mode: no cached dependency environment or manifest index "
            "entry exists and no local wheelhouse is configured",
            reason="offline-miss",
        )
    resolved = _resolve(
        requirements,
        index_url=config.index_url,
        budgets=config.budgets,
    )
    lease = cache.lease_for(resolved)
    try:
        existing = _load_manifest_index(config, path)
        created = float(existing[1]["created"]) if existing is not None else None
        _write_manifest_index(config, path, resolved, created=created)
    except BaseException:
        lease.release()
        raise
    return lease


def _resolve_for_description(dependencies: str, *, kind: str, extra: str | None) -> ResolvedSet:
    requirements = parse_dependency_manifest(dependencies, kind=kind, extra=extra)
    config = get_dependency_config()
    if config.offline:
        path = _manifest_index_path(config, dependencies, kind, extra)
        entry = _load_manifest_index(config, path)
        if entry is not None:
            return entry[0]
        if config.wheelhouse:
            return _resolve_offline_wheelhouse(requirements, config)
        raise OfflineMiss(
            "offline mode: no cached dependency manifest index entry exists "
            "and no local wheelhouse is configured",
            reason="offline-miss",
        )
    return _resolve(
        requirements,
        index_url=config.index_url,
        budgets=config.budgets,
    )


def describe_environment(
    dependencies: str | None = None,
    *,
    kind: str = "requirements",
    extra: str | None = None,
) -> str:
    """Describe the interpreter and, when given, the manifest's resolved wheels.

    Resolution happens without installing or provisioning anything.  In
    offline mode the cache-side manifest index is read (and a configured
    local wheelhouse may be resolved without network access).

    Raises:
        ManifestRejected: When the manifest is invalid or refused.
        ResolutionError: When no wheel set matches this interpreter.
        BudgetExceeded: When a resolution budget is exceeded.
        OfflineMiss: Offline and nothing cached or resolvable locally.
    """
    if dependencies is not None and not isinstance(dependencies, str):
        raise TypeError("dependencies must be a str or None")
    if not _has_dependencies(dependencies):
        return _describe_environment(None)
    assert isinstance(dependencies, str)
    resolved = _resolve_for_description(dependencies, kind=kind, extra=extra)
    return _describe_environment(resolved)


def describe_for_tool_description(
    dependencies: str | None = None,
    *,
    kind: str = "requirements",
    extra: str | None = None,
    max_chars: int = 1200,
) -> str:
    """Compact single-paragraph variant of :func:`describe_environment`.

    ``max_chars`` is validated first, before any manifest parsing, index read,
    network access, or resolution.
    """
    _validate_max_chars(max_chars)
    if dependencies is not None and not isinstance(dependencies, str):
        raise TypeError("dependencies must be a str or None")
    if not _has_dependencies(dependencies):
        return _describe_for_tool_description(None, max_chars=max_chars)
    assert isinstance(dependencies, str)
    resolved = _resolve_for_description(dependencies, kind=kind, extra=extra)
    return _describe_for_tool_description(resolved, max_chars=max_chars)
