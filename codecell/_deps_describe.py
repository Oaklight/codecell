"""Describe the execution environment to callers (#46)."""

from __future__ import annotations

from ._deps_types import ResolvedSet


def describe_environment(resolved: ResolvedSet | None = None) -> str:
    """Return a text description of the interpreter and resolved packages.

    Generated at runtime from the real interpreter and, when given, a
    :class:`ResolvedSet`; never from a hardcoded version table.
    """
    raise NotImplementedError
