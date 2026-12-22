"""Sealed configuration and integrity checks (#47)."""

from __future__ import annotations

from ._deps_types import DepsConfig


def load_config(**overrides: object) -> DepsConfig:
    """Build the frozen deployment config from arguments and ``CODECELL_*`` env.

    Arguments win over the environment.  The environment is read once.

    Raises:
        ValueError: On conflicting or invalid settings.
    """
    raise NotImplementedError


def verify_cache_entry(path: str) -> None:
    """Verify a cache entry against its hash manifest.

    Raises:
        IntegrityError: On mismatch.
    """
    raise NotImplementedError


def verify_codecell_files() -> None:
    """Verify the installed codecell files against their recorded hashes.

    Raises:
        IntegrityError: On mismatch.
    """
    raise NotImplementedError
