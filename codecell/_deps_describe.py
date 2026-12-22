"""Describe the execution environment to callers (#46).

The description is generated at runtime from the real interpreter and, when
given, a :class:`~codecell._deps_types.ResolvedSet`.  It is pure data: no
network access, no installs, no side effects.

Text format (``format_version: 1``) produced by :func:`describe_environment`:

1. ``format_version: 1`` on its own line.
2. One ``interpreter:`` line with space-separated ``key=value`` fields from
   the running interpreter: ``implementation`` (``sys.implementation.name``),
   ``version`` (``platform.python_version()``), ``platform``
   (``sysconfig.get_platform()``), ``machine`` (``platform.machine()``),
   ``os`` (``platform.system()``), ``venv`` and ``ensurepip``
   (``yes``/``no``), ``codecell_python`` (the supported Python range,
   ``>=3.10``), and ``supported`` (``yes``/``no`` for the running version).
3. When a ``ResolvedSet`` is given, a ``resolved_for:`` line with that set's
   ``implementation``, ``python`` and ``platform``.
4. Under ``requested:`` one line per requested requirement, indented by two
   spaces: ``name specifier -> version (wheel filename)``.  Requirements are
   sorted by name and specifier; ``requested: none`` when there are none.
5. ``transitive:`` followed by a compact comma-separated list of wheels not
   named by any requirement, formatted ``name==version (wheel filename)`` and
   sorted by name, version and filename; ``transitive: none`` when empty.

All values are ASCII: non-ASCII characters are escaped.  Ordering is
deterministic.  Requirements dropped by environment markers are not reported
because a ``ResolvedSet`` does not record them.
"""

from __future__ import annotations

import importlib.util
import platform
import re
import sys
import sysconfig
from dataclasses import dataclass

from ._deps_types import Requirement, ResolvedSet, ResolvedWheel

__all__ = ["describe_environment", "describe_for_tool_description"]

_FORMAT_VERSION = 1
_CODECELL_PYTHON_RANGE = ">=3.10"
_MIN_SUPPORTED_PYTHON = (3, 10)


@dataclass(frozen=True)
class _InterpreterInfo:
    """Facts read from the running interpreter."""

    implementation: str
    version: str
    platform_tag: str
    machine: str
    os_name: str
    venv_available: bool
    ensurepip_available: bool
    python_supported: bool


def _ascii(value: object) -> str:
    """Return ``value`` as single-line ASCII text."""
    text = str(value).replace("\r", "\\r").replace("\n", "\\n")
    return text.encode("ascii", "backslashreplace").decode("ascii")


def _module_available(name: str) -> bool:
    """Return whether ``name`` can be imported without importing it."""
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def _interpreter_info() -> _InterpreterInfo:
    """Read the interpreter facts used by the description."""
    version_info = sys.version_info
    supported = (version_info.major, version_info.minor) >= _MIN_SUPPORTED_PYTHON
    return _InterpreterInfo(
        implementation=sys.implementation.name,
        version=platform.python_version(),
        platform_tag=sysconfig.get_platform(),
        machine=platform.machine(),
        os_name=platform.system(),
        venv_available=_module_available("venv"),
        ensurepip_available=_module_available("ensurepip"),
        python_supported=supported,
    )


def _normalise_name(name: str) -> str:
    """Normalise a project name as PEP 503 does."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _header_line(info: _InterpreterInfo) -> str:
    """Format the single interpreter header line."""
    return (
        f"interpreter: implementation={_ascii(info.implementation)} "
        f"version={_ascii(info.version)} platform={_ascii(info.platform_tag)} "
        f"machine={_ascii(info.machine)} os={_ascii(info.os_name)} "
        f"venv={'yes' if info.venv_available else 'no'} "
        f"ensurepip={'yes' if info.ensurepip_available else 'no'} "
        f"codecell_python={_CODECELL_PYTHON_RANGE} "
        f"supported={'yes' if info.python_supported else 'no'}"
    )


def _wheel_sort_key(wheel: ResolvedWheel) -> tuple[str, str, str, str]:
    """Return a deterministic sort key for a wheel."""
    return (_normalise_name(wheel.name), wheel.name, wheel.version, wheel.filename)


def _requirement_sort_key(req: Requirement) -> tuple[object, ...]:
    """Return a deterministic sort key for a requirement."""
    return (
        _normalise_name(req.name),
        req.name,
        req.specifier,
        req.extras,
        req.marker,
        req.hashes,
    )


def _resolved_entries(resolved: ResolvedSet) -> tuple[list[str], list[str]]:
    """Return requested requirement lines and transitive wheel entries."""
    wheels_by_name: dict[str, list[ResolvedWheel]] = {}
    for wheel in sorted(resolved.wheels, key=_wheel_sort_key):
        wheels_by_name.setdefault(_normalise_name(wheel.name), []).append(wheel)

    requested_names = {_normalise_name(req.name) for req in resolved.requirements}
    requested: list[str] = []
    for req in sorted(resolved.requirements, key=_requirement_sort_key):
        label = f"{_ascii(req.name)}{_ascii(req.specifier)}"
        wheels = wheels_by_name.get(_normalise_name(req.name))
        if wheels:
            wheel = wheels[0]
            target = f"{_ascii(wheel.version)} ({_ascii(wheel.filename)})"
        else:
            target = "(no matching wheel)"
        requested.append(f"{label} -> {target}")

    transitive: list[str] = []
    for wheel in sorted(resolved.wheels, key=_wheel_sort_key):
        if _normalise_name(wheel.name) in requested_names:
            continue
        transitive.append(
            f"{_ascii(wheel.name)}=={_ascii(wheel.version)} ({_ascii(wheel.filename)})"
        )
    return requested, transitive


def describe_environment(resolved: ResolvedSet | None = None) -> str:
    """Return a text description of the interpreter and resolved packages.

    Generated at runtime from the real interpreter and, when given, a
    :class:`ResolvedSet`; never from a hardcoded version table.  See the
    module docstring for the documented ``format_version: 1`` layout.

    Args:
        resolved: Optional resolved wheel set to describe.

    Returns:
        A multi-line ASCII description with a deterministic order.
    """
    info = _interpreter_info()
    lines = [f"format_version: {_FORMAT_VERSION}", _header_line(info)]
    if resolved is not None:
        lines.append(
            f"resolved_for: implementation={_ascii(resolved.implementation)} "
            f"python={_ascii(resolved.python)} platform={_ascii(resolved.platform)}"
        )
        requested, transitive = _resolved_entries(resolved)
        if requested:
            lines.append("requested:")
            lines.extend(f"  {entry}" for entry in requested)
        else:
            lines.append("requested: none")
        if transitive:
            lines.append("transitive: " + ", ".join(transitive))
        else:
            lines.append("transitive: none")
    return "\n".join(lines)


def _compact_paragraph(resolved: ResolvedSet | None) -> str:
    """Build the full single-paragraph description."""
    info = _interpreter_info()
    venv = "available" if info.venv_available else "not available"
    ensurepip = "available" if info.ensurepip_available else "not available"
    supported = "supported" if info.python_supported else "not supported"
    parts = [
        f"This environment runs {_ascii(info.implementation)} {_ascii(info.version)} "
        f"on {_ascii(info.os_name)} ({_ascii(info.platform_tag)}, {_ascii(info.machine)}).",
        f"venv is {venv}; ensurepip is {ensurepip}.",
        f"codecell supports Python {_CODECELL_PYTHON_RANGE} and this interpreter is {supported}.",
    ]
    if resolved is not None:
        requested, transitive = _resolved_entries(resolved)
        parts.append(
            f"Resolved for {_ascii(resolved.implementation)} {_ascii(resolved.python)} "
            f"on {_ascii(resolved.platform)}."
        )
        parts.append("Requested: " + ("; ".join(requested) if requested else "none") + ".")
        parts.append(
            "Transitive wheels: " + (", ".join(transitive) if transitive else "none") + "."
        )
    return " ".join(parts)


def _truncate_paragraph(text: str, max_chars: int) -> str:
    """Truncate ``text`` at a whitespace-token boundary with an omitted count."""
    if max_chars <= 0:
        raise ValueError("max_chars must be positive")
    if len(text) <= max_chars:
        return text
    tokens = text.split(" ")
    total = len(tokens)
    for keep in range(total - 1, -1, -1):
        suffix = f" ...({total - keep} more)"
        prefix = " ".join(tokens[:keep])
        candidate = f"{prefix}{suffix}" if prefix else suffix
        if len(candidate) <= max_chars:
            return candidate
    raise ValueError("max_chars is too small to include the truncation marker")


def describe_for_tool_description(
    resolved: ResolvedSet | None = None, *, max_chars: int = 1200
) -> str:
    """Return a compact, single-paragraph description for a tool description.

    Args:
        resolved: Optional resolved wheel set to describe.
        max_chars: Maximum length of the returned string.

    Returns:
        Plain ASCII text on one line.  When the full text is longer than
        ``max_chars`` it is cut at a whitespace-token boundary and ends with
        `` ...(N more)``, where ``N`` is the number of omitted tokens.

    Raises:
        ValueError: When ``max_chars`` is not positive or cannot fit the
            truncation marker.
    """
    return _truncate_paragraph(_compact_paragraph(resolved), max_chars)
