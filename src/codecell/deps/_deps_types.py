"""Shared types for dependency-aware environments (epic #43).

The pieces are built in separate modules so they can land independently:

- ``_deps_manifest``: parse a caller manifest and apply the accept/refuse
  policy (#44).
- ``_deps_env``: provision a disposable venv and manage the cache (#45).
- ``_deps_describe``: describe the environment to callers (#46).
- ``_deps_integrity``: sealed config and integrity checks (#47).

This module holds only the data the pieces exchange.
"""

from __future__ import annotations

from dataclasses import dataclass, field


class DependencyError(Exception):
    """Base class for dependency-environment failures.

    Attributes:
        package: Normalised package name the error is about, when known.
        reason: Short machine-readable reason code.
    """

    def __init__(self, message: str, *, package: str | None = None, reason: str = "") -> None:
        super().__init__(message)
        self.package = package
        self.reason = reason


class ManifestRejected(DependencyError):
    """The manifest contains an entry or option the policy refuses."""


class ResolutionError(DependencyError):
    """No acceptable wheel set exists for this interpreter and platform."""


class BudgetExceeded(DependencyError):
    """A package-count, size, or time budget was exceeded."""


class OfflineMiss(DependencyError):
    """Offline mode is on and the environment is not cached."""


class IntegrityError(DependencyError):
    """A cache entry or a codecell file does not match its recorded hash."""


@dataclass(frozen=True)
class Requirement:
    """One accepted dependency line.

    Attributes:
        name: PEP 503 normalised project name.
        extras: Sorted extras requested.
        specifier: PEP 440 specifier text, ``""`` when unpinned.
        marker: PEP 508 environment marker text, ``""`` when absent.
        hashes: ``sha256:...`` digests pinned in the manifest, if any.
    """

    name: str
    extras: tuple[str, ...] = ()
    specifier: str = ""
    marker: str = ""
    hashes: tuple[str, ...] = ()


@dataclass(frozen=True)
class ResolvedWheel:
    """A concrete wheel chosen for the current interpreter.

    ``url`` is the URL the resolver's index reported for the wheel.  Offline
    wheelhouse resolution records the local file path there; networked
    provisioning uses it with :class:`~codecell.deps._deps_env.NetworkWheelSource`.
    It is not part of :meth:`ResolvedSet.spec_hash` so cached wheel sets stay
    keyed by content, not by mirror location.
    """

    name: str
    version: str
    filename: str
    sha256: str = ""
    size: int = 0
    url: str = ""


@dataclass(frozen=True)
class ResolvedSet:
    """The result of resolving a manifest on one interpreter.

    Attributes:
        python: ``major.minor.micro`` of the interpreter used for resolution.
        implementation: Interpreter implementation name (for example ``cpython``).
        platform: Platform tag text used to select wheels.
        requirements: The accepted manifest entries, in order.
        wheels: Chosen wheels, including transitive dependencies.
    """

    python: str
    implementation: str
    platform: str
    requirements: tuple[Requirement, ...] = ()
    wheels: tuple[ResolvedWheel, ...] = ()

    def spec_hash(self) -> str:
        """Return a stable hash of the resolved wheel set (cache key part)."""
        import hashlib

        h = hashlib.sha256()
        h.update(f"{self.implementation}|{self.python}|{self.platform}\n".encode())
        for w in sorted(self.wheels, key=lambda w: (w.name, w.version, w.filename)):
            h.update(f"{w.name}=={w.version}|{w.filename}|{w.sha256}\n".encode())
        return h.hexdigest()


@dataclass(frozen=True)
class Budgets:
    """Limits on one provisioning run."""

    max_packages: int = 64
    max_download_bytes: int = 512 * 1024 * 1024
    max_unpacked_bytes: int = 1024 * 1024 * 1024
    install_timeout: float = 300.0


@dataclass(frozen=True)
class DepsConfig:
    """Deployment-time configuration, frozen at construction (#45, #47).

    There is no setter.  Values come from constructor arguments or the
    ``CODECELL_*`` environment variables, read once; later environment
    changes are ignored.

    Attributes:
        cache_dir: Cache root.  ``load_config`` always resolves the per-OS
            default from its environment snapshot and stores an absolute path
            here; a bare ``DepsConfig()`` may still carry ``None``.
        offline: When true, no network access; only cached environments or
            ``wheelhouse`` are used.
        index_url: The single package index, or ``None`` for PyPI.
        wheelhouse: Optional local directory of wheels (used offline).
        entry_idle_ttl: Seconds an unused cache entry lives.
        cache_ttl: Seconds after creation when any entry expires.
        cache_max_bytes: Size cap for the whole cache.
        sweep_interval: Minimum seconds between cache sweeps.
        budgets: Limits for one provisioning run.
    """

    cache_dir: str | None = None
    offline: bool = False
    index_url: str | None = None
    wheelhouse: str | None = None
    entry_idle_ttl: float = 24 * 3600.0
    cache_ttl: float = 7 * 24 * 3600.0
    cache_max_bytes: int = 2 * 1024 * 1024 * 1024
    sweep_interval: float = 3600.0
    budgets: Budgets = field(default_factory=Budgets)
