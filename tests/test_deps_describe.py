"""Tests for the runtime environment description (#46)."""

from __future__ import annotations

import re
import types

import pytest

from codecell import _deps_describe as deps_describe
from codecell._deps_types import Requirement, ResolvedSet, ResolvedWheel


def _wheel(
    name: str,
    version: str,
    *,
    filename: str | None = None,
    sha256: str = "",
    size: int = 0,
) -> ResolvedWheel:
    return ResolvedWheel(
        name=name,
        version=version,
        filename=filename or f"{name}-{version}-py3-none-any.whl",
        sha256=sha256,
        size=size,
    )


def _resolved(
    requirements: tuple[Requirement, ...] = (),
    wheels: tuple[ResolvedWheel, ...] = (),
) -> ResolvedSet:
    return ResolvedSet(
        python="3.12.3",
        implementation="cpython",
        platform="linux_x86_64",
        requirements=requirements,
        wheels=wheels,
    )


def _sample_resolved() -> ResolvedSet:
    return _resolved(
        requirements=(
            Requirement(name="requests", specifier=">=2.31"),
            Requirement(name="numpy", specifier=">=1.26"),
        ),
        wheels=(
            _wheel(
                "numpy",
                "2.1.3",
                filename="numpy-2.1.3-cp312-cp312-linux_x86_64.whl",
            ),
            _wheel("idna", "3.7"),
            _wheel(
                "requests",
                "2.32.3",
                filename="requests-2.32.3-py3-none-any.whl",
            ),
            _wheel("certifi", "2024.8.30"),
        ),
    )


@pytest.fixture
def fixed_info(monkeypatch: pytest.MonkeyPatch) -> deps_describe._InterpreterInfo:
    info = deps_describe._InterpreterInfo(
        implementation="cpython",
        version="3.12.3",
        platform_tag="linux-x86_64",
        machine="x86_64",
        os_name="Linux",
        venv_available=True,
        ensurepip_available=True,
        python_supported=True,
    )
    monkeypatch.setattr(deps_describe, "_interpreter_info", lambda: info)
    return info


def test_exports() -> None:
    assert deps_describe.__all__ == [
        "describe_environment",
        "describe_for_tool_description",
    ]


def test_interpreter_info_reads_runtime_sources(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(deps_describe.platform, "python_version", lambda: "3.13.1")
    monkeypatch.setattr(deps_describe.platform, "machine", lambda: "arm64")
    monkeypatch.setattr(deps_describe.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(deps_describe.sysconfig, "get_platform", lambda: "macosx-15.0-arm64")
    monkeypatch.setattr(deps_describe.sys, "implementation", types.SimpleNamespace(name="pypy"))
    monkeypatch.setattr(
        deps_describe.sys,
        "version_info",
        types.SimpleNamespace(major=3, minor=13, micro=1),
    )
    monkeypatch.setattr(deps_describe, "_module_available", lambda name: name == "venv")

    info = deps_describe._interpreter_info()

    assert info == deps_describe._InterpreterInfo(
        implementation="pypy",
        version="3.13.1",
        platform_tag="macosx-15.0-arm64",
        machine="arm64",
        os_name="Darwin",
        venv_available=True,
        ensurepip_available=False,
        python_supported=True,
    )


def test_interpreter_info_marks_old_python_unsupported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        deps_describe.sys,
        "version_info",
        types.SimpleNamespace(major=3, minor=9, micro=18),
    )
    assert deps_describe._interpreter_info().python_supported is False


def test_description_reflects_patched_interpreter_info(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    info = deps_describe._InterpreterInfo(
        implementation="pypy",
        version="3.99.7",
        platform_tag="win32",
        machine="AMD64",
        os_name="Windows",
        venv_available=False,
        ensurepip_available=True,
        python_supported=False,
    )
    monkeypatch.setattr(deps_describe, "_interpreter_info", lambda: info)

    text = deps_describe.describe_environment()
    lines = text.splitlines()
    assert lines[0] == "format_version: 1"
    assert lines[1] == (
        "interpreter: implementation=pypy version=3.99.7 platform=win32 "
        "machine=AMD64 os=Windows venv=no ensurepip=yes "
        "codecell_python=>=3.10 supported=no"
    )


def test_resolved_lines_and_transitive_list(
    fixed_info: deps_describe._InterpreterInfo,
) -> None:
    text = deps_describe.describe_environment(_sample_resolved())

    assert text == "\n".join(
        [
            "format_version: 1",
            "interpreter: implementation=cpython version=3.12.3 "
            "platform=linux-x86_64 machine=x86_64 os=Linux venv=yes "
            "ensurepip=yes codecell_python=>=3.10 supported=yes",
            "resolved_for: implementation=cpython python=3.12.3 platform=linux_x86_64",
            "requested:",
            "  numpy>=1.26 -> 2.1.3 (numpy-2.1.3-cp312-cp312-linux_x86_64.whl)",
            "  requests>=2.31 -> 2.32.3 (requests-2.32.3-py3-none-any.whl)",
            "transitive: certifi==2024.8.30 (certifi-2024.8.30-py3-none-any.whl), "
            "idna==3.7 (idna-3.7-py3-none-any.whl)",
        ]
    )


def test_missing_wheel_is_reported(
    fixed_info: deps_describe._InterpreterInfo,
) -> None:
    resolved = _resolved(
        requirements=(Requirement(name="foo", specifier=">=1"),),
        wheels=(_wheel("bar", "2.0"),),
    )

    text = deps_describe.describe_environment(resolved)

    assert "  foo>=1 -> (no matching wheel)" in text
    assert "transitive: bar==2.0 (bar-2.0-py3-none-any.whl)" in text


def test_none_input_has_header_only(
    fixed_info: deps_describe._InterpreterInfo,
) -> None:
    text = deps_describe.describe_environment(None)
    lines = text.splitlines()
    assert lines == [
        "format_version: 1",
        "interpreter: implementation=cpython version=3.12.3 "
        "platform=linux-x86_64 machine=x86_64 os=Linux venv=yes "
        "ensurepip=yes codecell_python=>=3.10 supported=yes",
    ]
    assert deps_describe.describe_environment() == text

    compact = deps_describe.describe_for_tool_description(None)
    assert compact == (
        "This environment runs cpython 3.12.3 on Linux (linux-x86_64, x86_64). "
        "venv is available; ensurepip is available. "
        "codecell supports Python >=3.10 and this interpreter is supported."
    )


def test_empty_resolved_set(fixed_info: deps_describe._InterpreterInfo) -> None:
    resolved = _resolved()

    text = deps_describe.describe_environment(resolved)
    assert "resolved_for: implementation=cpython python=3.12.3 platform=linux_x86_64" in text
    assert "requested: none" in text
    assert "transitive: none" in text
    assert "  " not in text

    compact = deps_describe.describe_for_tool_description(resolved)
    assert "Requested: none." in compact
    assert "Transitive wheels: none." in compact
    assert "\n" not in compact


def test_output_is_deterministic(
    fixed_info: deps_describe._InterpreterInfo,
) -> None:
    first = _sample_resolved()
    second = ResolvedSet(
        python=first.python,
        implementation=first.implementation,
        platform=first.platform,
        requirements=tuple(reversed(first.requirements)),
        wheels=tuple(reversed(first.wheels)),
    )

    assert deps_describe.describe_environment(first) == deps_describe.describe_environment(second)
    assert deps_describe.describe_environment(first) == deps_describe.describe_environment(first)
    assert deps_describe.describe_for_tool_description(
        first
    ) == deps_describe.describe_for_tool_description(second)


def test_tool_description_is_compact_single_paragraph(
    fixed_info: deps_describe._InterpreterInfo,
) -> None:
    compact = deps_describe.describe_for_tool_description(_sample_resolved())

    assert len(compact) <= 1200
    assert compact.isascii()
    assert "\n" not in compact
    assert "more)" not in compact
    assert compact.startswith(
        "This environment runs cpython 3.12.3 on Linux (linux-x86_64, x86_64)."
    )
    assert "numpy>=1.26 -> 2.1.3 (numpy-2.1.3-cp312-cp312-linux_x86_64.whl)" in compact
    assert "Transitive wheels: certifi==2024.8.30" in compact


def test_tool_description_truncates_at_token_boundary(
    fixed_info: deps_describe._InterpreterInfo,
) -> None:
    resolved = _resolved(
        requirements=tuple(Requirement(name=f"pkg{i:02d}", specifier=">=1.0") for i in range(40)),
        wheels=tuple(_wheel(f"pkg{i:02d}", f"1.{i}.0") for i in range(40)),
    )
    full = deps_describe.describe_for_tool_description(resolved, max_chars=10_000)
    result = deps_describe.describe_for_tool_description(resolved, max_chars=240)

    assert len(result) <= 240
    match = re.search(r" \.\.\.\((\d+) more\)$", result)
    assert match is not None
    omitted = int(match.group(1))
    prefix = result[: match.start()]
    full_tokens = full.split(" ")
    prefix_tokens = prefix.split(" ")
    assert prefix_tokens == full_tokens[: len(prefix_tokens)]
    assert omitted == len(full_tokens) - len(prefix_tokens)
    assert omitted > 0


@pytest.mark.parametrize("max_chars", [0, -1, 5])
def test_tool_description_rejects_impossible_max_chars(
    fixed_info: deps_describe._InterpreterInfo, max_chars: int
) -> None:
    with pytest.raises(ValueError):
        deps_describe.describe_for_tool_description(_sample_resolved(), max_chars=max_chars)


def test_output_is_ascii_safe(fixed_info: deps_describe._InterpreterInfo) -> None:
    resolved = _resolved(
        requirements=(Requirement(name="caf\u00e9", specifier=">=1"),),
        wheels=(_wheel("caf\u00e9", "1.0", filename="caf\u00e9-1.0-py3-none-any.whl"),),
    )

    text = deps_describe.describe_environment(resolved)
    compact = deps_describe.describe_for_tool_description(resolved)

    assert text.isascii()
    assert compact.isascii()
    assert "\\xe9" in text
    assert "\n" not in compact
