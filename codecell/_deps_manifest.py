"""Manifest parsing and the accept/refuse policy (#44)."""

from __future__ import annotations

from ._deps_types import Budgets, Requirement, ResolvedSet


def parse_manifest(
    text: str, *, kind: str = "requirements", extra: str | None = None
) -> tuple[Requirement, ...]:
    """Parse a caller manifest into accepted requirements.

    Args:
        text: ``requirements.txt`` text, or ``pyproject.toml`` text when
            ``kind="pyproject"`` (only ``[project].dependencies`` and the
            named optional-dependencies group are read).
        kind: ``"requirements"`` or ``"pyproject"``.
        extra: Optional-dependencies group to include for pyproject input.

    Returns:
        The accepted requirements, in manifest order.

    Raises:
        ManifestRejected: For a refused entry or option.
    """
    raise NotImplementedError


def resolve(
    requirements: tuple[Requirement, ...],
    *,
    index_url: str | None,
    budgets: Budgets,
    offline_wheelhouse: str | None = None,
) -> ResolvedSet:
    """Resolve requirements to concrete wheels for the current interpreter.

    Wheel-only; runs no package code and installs nothing.

    Raises:
        ResolutionError: When no acceptable wheel set exists.
        BudgetExceeded: When a budget is exceeded.
    """
    raise NotImplementedError
