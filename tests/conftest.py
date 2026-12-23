"""Shared pytest fixtures.

Admission control owns process-wide sealed configuration and EWMA state.
Reset it around every test so test order and xdist distribution cannot leak
factors or custom limits into unrelated modules.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest

import codecell.runtime._admission as admission

_ADMISSION_ENV = (
    "CODECELL_MAX_CONCURRENT",
    "CODECELL_MAX_QUEUED",
    "CODECELL_ADMISSION_WAIT_TIMEOUT",
    "CODECELL_ADMISSION_CAPACITY_UNITS",
    "CODECELL_ADMISSION_BASE_UNITS",
    "CODECELL_ADMISSION_CODE_UNITS_PER_KIB",
    "CODECELL_ADMISSION_STDIN_UNITS_PER_KIB",
    "CODECELL_ADMISSION_DEP_UNITS_PER_PACKAGE",
    "CODECELL_ADMISSION_TIMEOUT_UNITS_PER_SECOND",
    "CODECELL_ADMISSION_CPU_UNITS_PER_SECOND",
    "CODECELL_ADMISSION_WALL_UNITS_PER_SECOND",
    "CODECELL_ADMISSION_RSS_UNITS_PER_MIB",
    "CODECELL_ADMISSION_EWMA_ALPHA",
    "CODECELL_ADMISSION_MAX_PROVISION",
)


@pytest.fixture(autouse=True)
def _isolated_admission_state(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Reset sealed admission config, gate state, hooks, and environment per test."""
    for name in _ADMISSION_ENV:
        monkeypatch.delenv(name, raising=False)
    admission._reset_for_tests()
    yield
    admission._reset_for_tests()
