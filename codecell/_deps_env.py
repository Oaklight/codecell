"""Disposable venv provisioning and the TTL cache (#45)."""

from __future__ import annotations

from ._deps_types import DepsConfig, ResolvedSet


class EnvironmentCache:
    """Owns the cache directory and the provisioned environments.

    Constructed once with a frozen :class:`DepsConfig`.  There is no
    method that changes the configuration.
    """

    def __init__(self, config: DepsConfig) -> None:
        self._config = config
        raise NotImplementedError

    def interpreter_for(self, resolved: ResolvedSet) -> str:
        """Return the path of a Python interpreter with *resolved* installed.

        Provisions a disposable venv on a cache miss (wheel-only), reuses a
        cached one on a hit.

        Raises:
            OfflineMiss: Offline mode is on and the environment is not cached.
            BudgetExceeded: A provisioning budget was exceeded.
        """
        raise NotImplementedError

    def sweep(self) -> int:
        """Evict expired entries; return the number removed."""
        raise NotImplementedError
