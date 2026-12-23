"""Describe the execution environment to callers (#46).

The description is generated at runtime from the real interpreter and, when
given, a :class:`~codecell.deps._deps_types.ResolvedSet`.  It is pure data: no
network access, no installs, no side effects.

Text format (``format_version: 1``) produced by :func:`describe_environment`:

1. ``format_version: 1`` on its own line.
2. One ``interpreter:`` line with space-separated ``key=value`` fields from
   the running interpreter: ``implementation`` (``sys.implementation.name``),
   ``version`` (``platform.python_version()``), ``platform``
   (``sysconfig.get_platform()`` with ``-`` replaced by ``_``, the spelling
   wheel tags use), ``machine`` (``platform.machine()``), ``os``
   (``platform.system()``), ``venv_module`` and ``ensurepip``
   (``yes``/``no``), ``codecell_requires_python`` (the ``Requires-Python`` of
   the installed ``codecell`` distribution, double-quoted, e.g.
   ``">=3.10"``) and ``supported`` (``yes``/``no``/``unknown`` for the running
   version).  ``supported`` is computed only for the simple ``>=X.Y`` form;
   any other specifier yields ``unknown``.
3. When a ``ResolvedSet`` is given, a ``resolved_for:`` line with that set's
   ``implementation``, ``python`` and ``platform`` (platform spelled as in the
   header).  When any of these differ from the running interpreter, a
   ``mismatch:`` line follows, listing ``<field> resolved=<x> running=<y>``
   items separated by ``; ``.  A resolved ``python`` of ``3.12`` matches the
   running ``3.12.3``.
4. Under ``requested:`` one line per requested requirement, indented by two
   spaces: ``name[extras]specifier -> version (wheel filename)``, with no
   space between name, extras and specifier.  A requirement pinned by hashes
   gets a trailing ``[hashed]`` flag.  Requirements are sorted by name,
   specifier, extras and marker; ``requested: none`` when there are none.
   When several wheels share a name, the best one is shown: the highest
   version (best-effort ordering of the dotted version, pre-releases below
   the final release), then the first filename in sorted order.  The others
   follow as `` also: version (filename), ...`` in this long form only.
   A requirement without a wheel prints ``(skipped: marker <text>)`` when it
   carries an environment marker, otherwise ``(no matching wheel)``.  The
   resolver may also drop a requirement whose marker excludes it without
   leaving any record; such requirements cannot be reported.
5. ``transitive:`` followed by a compact comma-separated list of wheels not
   named by any requirement, formatted ``name==version (wheel filename)`` and
   sorted by name, version and filename; ``transitive: none`` when empty.

All values are ASCII.  Names, specifiers, filenames and markers come from a
caller-supplied manifest and end up in LLM-facing text, so every such value
is reduced to the charset ``[A-Za-z0-9._+\\-~=<>!,;\\[\\]()*@: ]``: control
characters are dropped and any other character becomes ``?``.  Ordering is
deterministic.
"""

from __future__ import annotations

import importlib.metadata
import importlib.util
import platform
import re
import sys
import sysconfig
import unicodedata
from dataclasses import dataclass

from ._deps_types import Requirement, ResolvedSet, ResolvedWheel

__all__ = ["describe_environment", "describe_for_tool_description"]

_FORMAT_VERSION = 1
# Used only when the ``codecell`` distribution metadata is unavailable.
_FALLBACK_REQUIRES_PYTHON = ">=3.10"
_MIN_MAX_CHARS = 64
_TRUNCATED_NOTE = "...(truncated)"

_SAFE_CHAR = re.compile(r"[A-Za-z0-9._+\-~=<>!,;\[\]()*@: ]")
_SIMPLE_RANGE = re.compile(r"\s*>=\s*(\d+)\.(\d+)\s*")
_VERSION_TOKEN = re.compile(r"\d+|[A-Za-z]+")
_PRE_TAGS = frozenset({"a", "b", "c", "rc", "alpha", "beta", "pre", "preview", "dev"})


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
    requires_python: str
    python_supported: bool | None


def _clean(value: object) -> str:
    """Return ``value`` reduced to the safe single-line ASCII charset."""
    out: list[str] = []
    for char in str(value):
        if unicodedata.category(char).startswith("C"):
            continue
        out.append(char if _SAFE_CHAR.fullmatch(char) else "?")
    return "".join(out)


def _module_available(name: str) -> bool:
    """Return whether ``name`` can be imported without importing it."""
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def _requires_python() -> str:
    """Return the ``Requires-Python`` of the installed ``codecell`` distribution."""
    try:
        value = importlib.metadata.metadata("codecell")["Requires-Python"]
    except Exception:  # noqa: BLE001 - metadata is best-effort
        value = None
    return str(value).strip() if value else _FALLBACK_REQUIRES_PYTHON


def _supported(requires_python: str, major: int, minor: int) -> bool | None:
    """Return whether ``major.minor`` satisfies a simple ``>=X.Y`` range, else ``None``."""
    match = _SIMPLE_RANGE.fullmatch(requires_python)
    if match is None:
        return None
    return (major, minor) >= (int(match.group(1)), int(match.group(2)))


def _normalise_platform(value: str) -> str:
    """Spell a platform tag the way wheel tags do (``-`` becomes ``_``)."""
    return value.replace("-", "_")


def _interpreter_info() -> _InterpreterInfo:
    """Read the interpreter facts used by the description."""
    version_info = sys.version_info
    requires_python = _requires_python()
    return _InterpreterInfo(
        implementation=sys.implementation.name,
        version=platform.python_version(),
        platform_tag=_normalise_platform(sysconfig.get_platform()),
        machine=platform.machine(),
        os_name=platform.system(),
        venv_available=_module_available("venv"),
        ensurepip_available=_module_available("ensurepip"),
        requires_python=requires_python,
        python_supported=_supported(requires_python, version_info.major, version_info.minor),
    )


def _normalise_name(name: str) -> str:
    """Normalise a project name as PEP 503 does."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _yes_no(flag: bool) -> str:
    return "yes" if flag else "no"


def _supported_word(supported: bool | None) -> str:
    if supported is None:
        return "unknown"
    return _yes_no(supported)


def _header_line(info: _InterpreterInfo) -> str:
    """Format the single interpreter header line."""
    return (
        f"interpreter: implementation={_clean(info.implementation)} "
        f"version={_clean(info.version)} platform={_clean(info.platform_tag)} "
        f"machine={_clean(info.machine)} os={_clean(info.os_name)} "
        f"venv_module={_yes_no(info.venv_available)} "
        f"ensurepip={_yes_no(info.ensurepip_available)} "
        f'codecell_requires_python="{_clean(info.requires_python)}" '
        f"supported={_supported_word(info.python_supported)}"
    )


def _python_matches(resolved_python: str, running: str) -> bool:
    """Return whether a resolved Python (``3.12`` or ``3.12.3``) fits the running one."""
    return resolved_python == running or running.startswith(resolved_python + ".")


def _mismatches(info: _InterpreterInfo, resolved: ResolvedSet) -> list[str]:
    """Return ``field resolved=x running=y`` items where the set differs from this interpreter."""
    items: list[str] = []
    if resolved.implementation.lower() != info.implementation.lower():
        items.append(
            f"implementation resolved={_clean(resolved.implementation)} "
            f"running={_clean(info.implementation)}"
        )
    if not _python_matches(resolved.python, info.version):
        items.append(f"python resolved={_clean(resolved.python)} running={_clean(info.version)}")
    resolved_platform = _normalise_platform(resolved.platform)
    if resolved_platform != info.platform_tag:
        items.append(
            f"platform resolved={_clean(resolved_platform)} running={_clean(info.platform_tag)}"
        )
    return items


def _resolved_for_line(resolved: ResolvedSet) -> str:
    return (
        f"resolved_for: implementation={_clean(resolved.implementation)} "
        f"python={_clean(resolved.python)} "
        f"platform={_clean(_normalise_platform(resolved.platform))}"
    )


def _version_key(version: str) -> tuple[tuple[int, int, str], ...]:
    """Return a best-effort ordering key for a dotted version string."""
    key: list[tuple[int, int, str]] = []
    for token in _VERSION_TOKEN.findall(version):
        if token.isdigit():
            key.append((1, int(token), ""))
        elif token.lower() in _PRE_TAGS:
            key.append((-1, 0, token.lower()))
        else:
            key.append((1, 0, token.lower()))
    key.append((0, 0, ""))
    return tuple(key)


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


def _best_first(wheels: list[ResolvedWheel]) -> list[ResolvedWheel]:
    """Order same-name wheels: highest version first, then sorted filename."""
    by_filename = sorted(wheels, key=lambda wheel: wheel.filename)
    return sorted(by_filename, key=lambda wheel: _version_key(wheel.version), reverse=True)


def _wheel_text(wheel: ResolvedWheel) -> str:
    return f"{_clean(wheel.version)} ({_clean(wheel.filename)})"


def _requested_entry(
    req: Requirement, wheels: list[ResolvedWheel] | None, *, long_form: bool
) -> str:
    """Format one requested requirement as an atomic entry."""
    extras = f"[{','.join(_clean(extra) for extra in req.extras)}]" if req.extras else ""
    label = f"{_clean(req.name)}{extras}{_clean(req.specifier)}"
    if wheels:
        target = _wheel_text(wheels[0])
    elif req.marker:
        target = f"(skipped: marker {_clean(req.marker)})"
    else:
        target = "(no matching wheel)"
    if req.hashes:
        target += " [hashed]"
    if long_form and wheels and len(wheels) > 1:
        target += " also: " + ", ".join(_wheel_text(wheel) for wheel in wheels[1:])
    return f"{label} -> {target}"


def _resolved_entries(resolved: ResolvedSet, *, long_form: bool) -> tuple[list[str], list[str]]:
    """Return requested requirement entries and transitive wheel entries."""
    grouped: dict[str, list[ResolvedWheel]] = {}
    for wheel in resolved.wheels:
        grouped.setdefault(_normalise_name(wheel.name), []).append(wheel)
    wheels_by_name = {name: _best_first(group) for name, group in grouped.items()}

    requested_names = {_normalise_name(req.name) for req in resolved.requirements}
    requested = [
        _requested_entry(req, wheels_by_name.get(_normalise_name(req.name)), long_form=long_form)
        for req in sorted(resolved.requirements, key=_requirement_sort_key)
    ]
    transitive = [
        f"{_clean(wheel.name)}=={_wheel_text(wheel)}"
        for wheel in sorted(resolved.wheels, key=_wheel_sort_key)
        if _normalise_name(wheel.name) not in requested_names
    ]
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
        lines.append(_resolved_for_line(resolved))
        mismatches = _mismatches(info, resolved)
        if mismatches:
            lines.append("mismatch: " + "; ".join(mismatches))
        requested, transitive = _resolved_entries(resolved, long_form=True)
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


def _head_sentences(info: _InterpreterInfo, resolved: ResolvedSet | None) -> list[str]:
    """Return the interpreter-fact sentences, each kept or dropped whole."""
    supported = {
        True: "this interpreter is supported",
        False: "this interpreter is not supported",
        None: "whether this interpreter is supported is unknown",
    }[info.python_supported]
    head = [
        f"This environment runs {_clean(info.implementation)} {_clean(info.version)} "
        f"on {_clean(info.os_name)} ({_clean(info.platform_tag)}, {_clean(info.machine)}).",
        f"venv module is {'available' if info.venv_available else 'not available'}; "
        f"ensurepip is {'available' if info.ensurepip_available else 'not available'}.",
        f'codecell requires Python "{_clean(info.requires_python)}"; {supported}.',
    ]
    if resolved is not None:
        head.append(
            f"Resolved for {_clean(resolved.implementation)} {_clean(resolved.python)} "
            f"on {_clean(_normalise_platform(resolved.platform))}."
        )
        mismatches = _mismatches(info, resolved)
        if mismatches:
            head.append("Mismatch with this interpreter: " + "; ".join(mismatches) + ".")
    return head


def _assemble(
    head: list[str], requested: list[str], transitive: list[str], shown_r: int, shown_t: int
) -> str:
    """Join the head and the first ``shown_r``/``shown_t`` whole entries."""
    parts = list(head)
    if not requested:
        parts.append("Requested: none.")
    elif shown_r:
        parts.append("Requested: " + "; ".join(requested[:shown_r]) + ".")
    if not transitive:
        parts.append("Transitive wheels: none.")
    elif shown_t:
        parts.append("Transitive wheels: " + ", ".join(transitive[:shown_t]) + ".")
    more_r = len(requested) - shown_r
    more_t = len(transitive) - shown_t
    if more_r or more_t:
        parts.append(f"...({more_r} more requested, {more_t} more transitive)")
    return " ".join(parts)


def _truncate_head(head: list[str], max_chars: int) -> str:
    """Cut the interpreter facts at a sentence (else word) boundary with a note."""
    kept: list[str] = []
    for sentence in head:
        if len(" ".join([*kept, sentence])) + 1 + len(_TRUNCATED_NOTE) > max_chars:
            break
        kept.append(sentence)
    if kept:
        return " ".join(kept) + " " + _TRUNCATED_NOTE
    words = head[0].split(" ")
    for count in range(len(words) - 1, 0, -1):
        candidate = " ".join(words[:count]) + " " + _TRUNCATED_NOTE
        if len(candidate) <= max_chars:
            return candidate
    return _TRUNCATED_NOTE


def _fit(head: list[str], requested: list[str], transitive: list[str], max_chars: int) -> str:
    """Return the longest description of whole entries that fits ``max_chars``."""
    counts = [(len(requested), shown) for shown in range(len(transitive), -1, -1)]
    counts += [(shown, 0) for shown in range(len(requested) - 1, -1, -1)]
    for shown_r, shown_t in counts:
        text = _assemble(head, requested, transitive, shown_r, shown_t)
        if len(text) <= max_chars:
            return text
    return _truncate_head(head, max_chars)


def _validate_max_chars(max_chars: object) -> int:
    """Validate ``max_chars`` and return it; raise ``ValueError`` otherwise."""
    if isinstance(max_chars, bool) or not isinstance(max_chars, int):
        raise ValueError(f"max_chars must be an int, got {type(max_chars).__name__}")
    if max_chars < _MIN_MAX_CHARS:
        raise ValueError(f"max_chars must be at least {_MIN_MAX_CHARS}, got {max_chars}")
    return max_chars


def describe_for_tool_description(
    resolved: ResolvedSet | None = None, *, max_chars: int = 1200
) -> str:
    """Return a compact, single-paragraph description for a tool description.

    The text is built from whole pieces: interpreter facts first, then the
    requested entries in order, then the transitive wheels.  When it exceeds
    ``max_chars``, whole entries are dropped from the end of the transitive
    list first, then from the end of the requested list, and the text ends
    with ``...(N more requested, M more transitive)`` giving entry counts.
    No entry is ever cut in the middle.  If even the interpreter facts plus
    that marker do not fit, whole interpreter sentences are kept (cutting at
    a word boundary if not even one fits) followed by ``...(truncated)``.

    Args:
        resolved: Optional resolved wheel set to describe.
        max_chars: Maximum length of the returned string; an ``int`` (not a
            ``bool``) of at least 64.

    Returns:
        Plain ASCII text on one line, never longer than ``max_chars``.

    Raises:
        ValueError: When ``max_chars`` is not an ``int``, is a ``bool``, or is
            smaller than 64.
    """
    max_chars = _validate_max_chars(max_chars)
    head = _head_sentences(_interpreter_info(), resolved)
    if resolved is None:
        text = " ".join(head)
        return text if len(text) <= max_chars else _truncate_head(head, max_chars)
    requested, transitive = _resolved_entries(resolved, long_form=False)
    return _fit(head, requested, transitive, max_chars)
