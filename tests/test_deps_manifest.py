"""Unit tests for dependency manifest parsing and wheel-only resolution (#44)."""

from __future__ import annotations

import hashlib
import io
import json
import sys
import zipfile
from types import SimpleNamespace

import pytest

import codecell._deps_manifest as manifest
from codecell._deps_manifest import (
    IndexFile,
    _InterpreterInfo,
    parse_manifest,
    resolve,
)
from codecell._deps_types import (
    BudgetExceeded,
    Budgets,
    ManifestRejected,
    Requirement,
    ResolutionError,
)

LINUX = _InterpreterInfo(
    implementation="cpython",
    python_version=(3, 12),
    python_full_version="3.12.3",
    platform_system="Linux",
    platform_machine="x86_64",
    glibc_version=(2, 28),
)

FAKE_ENV = {
    "os_name": "posix",
    "sys_platform": "linux",
    "platform_machine": "x86_64",
    "platform_python_implementation": "CPython",
    "platform_release": "6.0",
    "platform_system": "Linux",
    "platform_version": "#1",
    "python_version": "3.10",
    "python_full_version": "3.10.4",
    "implementation_name": "cpython",
    "implementation_version": "3.10.4",
}


def _metadata(
    name: str,
    version: str,
    *,
    requires_dist: tuple[str, ...] = (),
    requires_python: str | None = None,
) -> bytes:
    lines = ["Metadata-Version: 2.1", f"Name: {name}", f"Version: {version}"]
    if requires_python is not None:
        lines.append(f"Requires-Python: {requires_python}")
    for dep in requires_dist:
        lines.append(f"Requires-Dist: {dep}")
    return ("\n".join(lines) + "\n\n").encode("utf-8")


def _wheel_zip(
    name: str,
    version: str,
    *,
    requires_dist: tuple[str, ...] = (),
    requires_python: str | None = None,
) -> bytes:
    buffer = io.BytesIO()
    dist = name.replace("-", "_")
    metadata = _metadata(
        name,
        version,
        requires_dist=requires_dist,
        requires_python=requires_python,
    )
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(f"{dist}-{version}.dist-info/METADATA", metadata)
        archive.writestr(f"{dist}/__init__.py", "")
    return buffer.getvalue()


def _write_wheel(directory, filename: str, data: bytes):
    path = directory / filename
    path.write_bytes(data)
    return path


def _file(
    filename: str,
    *,
    name: str = "",
    sha256: str = "",
    size: int = 0,
    requires_python: str = "",
    yanked: bool = False,
    has_metadata: bool = True,
) -> IndexFile:
    return IndexFile(
        filename=filename,
        url=f"https://index.invalid/{filename}",
        sha256=sha256,
        size=size,
        requires_python=requires_python,
        yanked=yanked,
        has_metadata=has_metadata,
        name=name,
    )


class FakeIndex:
    def __init__(self, files=None, *, metadata=None, wheels=None):
        self.files = {
            manifest._normalize_name(name): list(items) for name, items in (files or {}).items()
        }
        self.metadata = metadata or {}
        self.wheels = wheels or {}
        self.list_calls: list[str] = []
        self.metadata_calls: list[str] = []
        self.wheel_calls: list[tuple[str, int | None]] = []

    def list_files(self, name: str) -> tuple[IndexFile, ...]:
        self.list_calls.append(name)
        return tuple(self.files.get(name, ()))

    def fetch_metadata(self, file: IndexFile) -> bytes | None:
        self.metadata_calls.append(file.filename)
        return self.metadata.get(file.filename)

    def fetch_wheel(self, file: IndexFile, *, max_bytes: int | None = None) -> bytes:
        self.wheel_calls.append((file.filename, max_bytes))
        data = self.wheels[file.filename]
        if max_bytes is not None and len(data) > max_bytes:
            raise BudgetExceeded(
                f"download exceeds {max_bytes}",
                package=file.name or None,
                reason="max_download_bytes",
            )
        return data


def _use(monkeypatch, fake, info=None):
    monkeypatch.setattr(manifest, "_current_interpreter_info", lambda: info or LINUX)
    monkeypatch.setattr(manifest, "_make_index", lambda index_url: fake)


def _resolve(requirements, *, budgets=None):
    return resolve(
        requirements,
        index_url="https://index.invalid/simple/",
        budgets=budgets or Budgets(),
    )


# ---------------------------------------------------------------------------
# requirements.txt parsing
# ---------------------------------------------------------------------------


class TestParseRequirements:
    def test_basic_requirement_and_normalization(self):
        reqs = parse_manifest("Foo_Bar.baz>=1.0\nrequests[Security, socks]==2.31.0\n")
        assert reqs == (
            Requirement(name="foo-bar-baz", specifier=">=1.0"),
            Requirement(
                name="requests",
                extras=("security", "socks"),
                specifier="==2.31.0",
            ),
        )

    def test_comments_blank_lines_continuations_and_markers(self):
        text = (
            "\n"
            "# a comment\n"
            "requests>=2.0, \\\n"
            "  <3 ; python_version >= '3.0'  # inline\n"
            "plain  # trailing comment\n"
        )
        reqs = parse_manifest(text)
        assert len(reqs) == 2
        assert reqs[0].name == "requests"
        assert reqs[0].specifier == ">=2.0,<3"
        assert reqs[0].marker == "python_version >= '3.0'"
        assert reqs[1] == Requirement(name="plain")

    def test_hashes_attached_and_separated(self):
        h1 = "sha256:" + "a" * 64
        h2 = "sha384:" + "b" * 96
        reqs = parse_manifest(f"demo==1.0 --hash={h1} --hash {h2}\n")
        assert reqs == (Requirement(name="demo", specifier="==1.0", hashes=(h1, h2)),)

    def test_hash_after_marker(self):
        digest = "sha256:" + "c" * 64
        reqs = parse_manifest(f'demo>=1 ; python_version >= "3.0" --hash={digest}\n')
        assert reqs[0].marker == 'python_version >= "3.0"'
        assert reqs[0].hashes == (digest,)

    def test_parenthesized_and_specifier_forms(self):
        cases = [
            ("demo (>=1.0, <2)", ">=1.0,<2"),
            ("demo~=1.4.5", "~=1.4.5"),
            ("demo==1.2.*", "==1.2.*"),
            ("demo!=1.0", "!=1.0"),
            ("demo===v1.0+foo", "===v1.0+foo"),
            ("demo", ""),
        ]
        for line, expected in cases:
            reqs = parse_manifest(line)
            assert reqs[0].specifier == expected, line

    def test_marker_truthiness_current_interpreter(self):
        reqs = parse_manifest(
            'a; python_version >= "3.0"\n'
            'b; python_version < "3.0"\n'
            'c; sys_platform == "never"\n'
            'd; os_name == "nt" or python_version >= "3.0"\n'
        )
        assert [req.name for req in reqs] == ["a", "d"]

    def test_marker_evaluation_with_fake_environment(self):
        env = dict(FAKE_ENV)
        assert manifest._marker_applies('python_version == "3.10"', env=env)
        assert manifest._marker_applies(
            'python_version >= "3.10" and sys_platform == "linux"', env=env
        )
        assert manifest._marker_applies('python_version ~= "3.10"', env=env)
        assert manifest._marker_applies('python_version == "3.10.*"', env=env)
        assert manifest._marker_applies('"lin" in sys_platform', env=env)
        assert manifest._marker_applies('sys_platform not in "win32 darwin"', env=env)
        assert manifest._marker_applies(
            '(sys_platform == "win32" or os_name == "posix") and python_version >= "3.0"',
            env=env,
        )
        assert not manifest._marker_applies(
            'python_version < "3.10" or sys_platform == "win32"', env=env
        )
        assert manifest._marker_applies('python_version != "3.9"', env=env)

    def test_parse_manifest_uses_environment(self, monkeypatch):
        monkeypatch.setattr(manifest, "_environment", lambda: dict(FAKE_ENV))
        reqs = parse_manifest(
            'a; sys_platform == "linux"\n'
            'b; sys_platform == "win32"\n'
            'c; platform_machine == "x86_64"\n'
        )
        assert [req.name for req in reqs] == ["a", "c"]

    def test_unknown_marker_variable_rejected(self):
        with pytest.raises(ManifestRejected) as exc:
            parse_manifest("demo; foo_var == '1'")
        assert exc.value.reason == "bad_marker"
        assert exc.value.package == "demo"

    def test_extra_marker_variable_rejected_in_manifest(self):
        with pytest.raises(ManifestRejected) as exc:
            parse_manifest("demo; extra == 'dev'")
        assert exc.value.reason == "bad_marker"
        assert exc.value.package == "demo"

    @pytest.mark.parametrize(
        ("line", "reason", "package"),
        [
            ("demo @ https://example.invalid/demo-1.0-py3-none-any.whl", "url", "demo"),
            ("https://example.invalid/demo-1.0-py3-none-any.whl", "url", None),
            ("demo @ git+https://github.com/example/demo.git", "vcs", "demo"),
            ("git+https://github.com/example/demo.git#egg=demo", "vcs", "demo"),
            ("hg+https://example.invalid/demo", "vcs", None),
            ("demo @ file:///tmp/demo-1.0-py3-none-any.whl", "path", "demo"),
            ("file:///tmp/demo.whl", "path", None),
            ("./wheels/demo-1.0-py3-none-any.whl", "path", None),
            ("../demo", "path", None),
            ("/tmp/demo-1.0-py3-none-any.whl", "path", None),
            ("wheels/demo-1.0-py3-none-any.whl", "path", None),
            ("demo @ ../local", "path", "demo"),
            ("-e .", "editable", None),
            ("--editable=./pkg", "editable", None),
            ("demo==1.0 --editable ./pkg", "editable", "demo"),
            ("-r other.txt", "nested_file", None),
            ("--requirement=other.txt", "nested_file", None),
            ("-c constraints.txt", "nested_file", None),
            ("--constraint constraints.txt", "nested_file", None),
            ("demo==1.0 -r other.txt", "nested_file", "demo"),
            ("-i https://index.invalid/simple", "index_option", None),
            ("--index-url https://index.invalid/simple", "index_option", None),
            ("--extra-index-url https://index.invalid/simple", "index_option", None),
            ("-f ./wheels", "index_option", None),
            ("--find-links ./wheels", "index_option", None),
            ("--no-index", "index_option", None),
            ("--trusted-host example.invalid", "index_option", None),
            (
                "demo==1.0 --index-url https://index.invalid/simple",
                "index_option",
                "demo",
            ),
            ("--pre", "option", None),
            ("-U", "option", None),
            ("demo==1.0 --pre", "option", "demo"),
            ("--hash=sha256:" + "a" * 64, "option", None),
        ],
    )
    def test_refused_forms(self, line, reason, package):
        with pytest.raises(ManifestRejected) as exc:
            parse_manifest(line)
        assert exc.value.reason == reason
        assert exc.value.package == package

    @pytest.mark.parametrize(
        ("line", "reason", "package"),
        [
            ("demo==", "bad_requirement", "demo"),
            ("demo==not-a-version", "bad_requirement", "demo"),
            ("demo>=1.0.*", "bad_requirement", "demo"),
            ("demo~=1", "bad_requirement", "demo"),
            ("demo[bad extra]==1", "bad_requirement", "demo"),
            ("demo[]==1", "bad_requirement", "demo"),
            ("_demo==1", "bad_requirement", None),
            ("demo ==", "bad_requirement", "demo"),
            ("demo @", "bad_requirement", "demo"),
            ("demo==1 --hash=sha256:xyz", "bad_requirement", "demo"),
            ("demo==1 --hash=sha256:" + "a" * 63, "bad_requirement", "demo"),
            ("demo==1;", "bad_marker", "demo"),
            ("demo; python_version == ", "bad_marker", "demo"),
            ("demo; (python_version >= '3.0'", "bad_marker", "demo"),
        ],
    )
    def test_bad_requirements(self, line, reason, package):
        with pytest.raises(ManifestRejected) as exc:
            parse_manifest(line)
        assert exc.value.reason == reason
        assert exc.value.package == package

    def test_bad_arguments(self):
        with pytest.raises(ValueError):
            parse_manifest("demo==1", extra="dev")
        with pytest.raises(ValueError):
            parse_manifest("demo==1", kind="lockfile")


# ---------------------------------------------------------------------------
# pyproject.toml parsing
# ---------------------------------------------------------------------------

PYPROJECT = """\
[build-system]
requires = ["setuptools>=61"]
build-backend = "setuptools.build_meta"

[project]
name = "sample"
dependencies = [
    "requests>=2.0",
    "rich[text] ; python_version >= '3.0'",
    "dropped; sys_platform == 'never'",
]

[project.optional-dependencies]
dev = ["pytest>=7"]
docs = ["sphinx>=5"]

[project.scripts]
sample = "sample:main"

[tool.ruff]
line-length = 99
"""


class TestPyproject:
    def test_tomllib_path(self):
        if sys.version_info < (3, 11):
            pytest.skip("tomllib requires Python 3.11+")
        base = parse_manifest(PYPROJECT, kind="pyproject")
        assert [req.name for req in base] == ["requests", "rich"]
        assert base[1].extras == ("text",)
        assert base[1].marker == "python_version >= '3.0'"

        with_extra = parse_manifest(PYPROJECT, kind="pyproject", extra="dev")
        assert [req.name for req in with_extra] == ["requests", "rich", "pytest"]

        normalized_extra = parse_manifest(PYPROJECT, kind="pyproject", extra="Docs")
        assert [req.name for req in normalized_extra] == [
            "requests",
            "rich",
            "sphinx",
        ]

        missing = parse_manifest(PYPROJECT, kind="pyproject", extra="nope")
        assert [req.name for req in missing] == ["requests", "rich"]

    def test_direct_url_in_pyproject_refused(self):
        text = (
            "[project]\n"
            'dependencies = ["evil @ https://example.invalid/evil-1.0-py3-none-any.whl"]\n'
        )
        with pytest.raises(ManifestRejected) as exc:
            parse_manifest(text, kind="pyproject")
        assert exc.value.reason == "url"
        assert exc.value.package == "evil"

    def test_invalid_dependency_marker_in_pyproject(self):
        text = "[project]\ndependencies = [\"demo; unknown_var == 'x'\"]\n"
        with pytest.raises(ManifestRejected) as exc:
            parse_manifest(text, kind="pyproject")
        assert exc.value.reason == "bad_marker"
        assert exc.value.package == "demo"

    @pytest.mark.parametrize(
        "text",
        [
            '[project]\ndependencies = ["unterminated',
            "[project]\ndependencies = [1]",
            '[project.optional-dependencies]\ndev = "demo"',
            "not = [valid",
            "not toml ===",
            "[project\n",
        ],
    )
    def test_bad_toml_rejected(self, text):
        with pytest.raises(ManifestRejected) as exc:
            parse_manifest(text, kind="pyproject")
        assert exc.value.reason == "bad_toml"

    def test_empty_pyproject(self):
        assert parse_manifest("", kind="pyproject") == ()
        assert parse_manifest('[project]\nname = "x"\n', kind="pyproject") == ()

    def test_fallback_extract_direct(self):
        deps, groups = manifest._pyproject_extract_fallback(PYPROJECT)
        assert deps == [
            "requests>=2.0",
            "rich[text] ; python_version >= '3.0'",
            "dropped; sys_platform == 'never'",
        ]
        assert groups == {"dev": ["pytest>=7"], "docs": ["sphinx>=5"]}

    def test_fallback_comments_quotes_and_escapes(self):
        text = """
# top comment
[project]
"dependencies" = [
  'alpha>=1',  # single-quoted with trailing comma
  "beta==2.0",
]

[project.optional-dependencies]
"Dev.Tools" = ["ruff==0.1", 'pytest']
"""
        deps, groups = manifest._pyproject_extract_fallback(text)
        assert deps == ["alpha>=1", "beta==2.0"]
        assert groups == {"Dev.Tools": ["ruff==0.1", "pytest"]}

        escaped, _ = manifest._pyproject_extract_fallback('[project]\ndependencies = ["a\\tb"]\n')
        assert escaped == ["a\tb"]

    @pytest.mark.parametrize(
        "text",
        [
            '[project]\ndependencies = ["ok", 3]',
            '[project]\ndependencies = ["ok"',
            '[project]\ndependencies = ["""multi"""]',
            "[project]\nbad line",
            "[project\n",
            '[project]\ndependencies = ["a"\n"b"]',
            '[project]\ndependencies = ["\\q"]',
        ],
    )
    def test_fallback_rejects_unparseable(self, text):
        with pytest.raises(ManifestRejected) as exc:
            manifest._pyproject_extract_fallback(text)
        assert exc.value.reason == "bad_toml"

    def test_fallback_parity_with_tomllib(self):
        if sys.version_info < (3, 11):
            pytest.skip("tomllib requires Python 3.11+")
        assert manifest._pyproject_extract_fallback(
            PYPROJECT
        ) == manifest._pyproject_extract_tomllib(PYPROJECT)

    def test_force_fallback_dependency_list(self):
        deps = manifest._extract_pyproject_dependencies(
            PYPROJECT, extra="dev", force_fallback=True
        )
        assert deps == [
            "requests>=2.0",
            "rich[text] ; python_version >= '3.0'",
            "dropped; sys_platform == 'never'",
            "pytest>=7",
        ]


# ---------------------------------------------------------------------------
# Wheel tags and filenames
# ---------------------------------------------------------------------------


class TestTags:
    def test_linux_glibc_platform_tags(self):
        tags = manifest._platform_tags(LINUX)
        assert tags[0] == "manylinux_2_28_x86_64"
        assert "manylinux_2_17_x86_64" in tags
        assert "manylinux2014_x86_64" in tags
        assert "manylinux2010_x86_64" in tags
        assert "manylinux1_x86_64" in tags
        assert "linux_x86_64" in tags
        assert not any(tag.startswith("musllinux") for tag in tags)

    def test_linux_musl_platform_tags(self):
        info = _InterpreterInfo(
            implementation="cpython",
            python_version=(3, 11),
            python_full_version="3.11.8",
            platform_system="Linux",
            platform_machine="aarch64",
            musl_version=(1, 2),
        )
        tags = manifest._platform_tags(info)
        assert tags[0] == "musllinux_1_2_aarch64"
        assert "musllinux_1_1_aarch64" in tags
        assert "linux_aarch64" in tags
        assert not any(tag.startswith("manylinux") for tag in tags)

    def test_macos_platform_tags(self):
        arm = _InterpreterInfo(
            implementation="cpython",
            python_version=(3, 12),
            python_full_version="3.12.3",
            platform_system="Darwin",
            platform_machine="arm64",
            macos_version=(14, 2),
        )
        arm_tags = manifest._platform_tags(arm)
        assert arm_tags[0] == "macosx_14_2_arm64"
        assert "macosx_14_2_universal2" in arm_tags
        assert "macosx_11_0_arm64" in arm_tags
        assert not any(tag.startswith("macosx_10_") for tag in arm_tags)

        x86 = _InterpreterInfo(
            implementation="cpython",
            python_version=(3, 12),
            python_full_version="3.12.3",
            platform_system="Darwin",
            platform_machine="x86_64",
            macos_version=(12, 6),
        )
        x86_tags = manifest._platform_tags(x86)
        assert x86_tags[0] == "macosx_12_6_x86_64"
        assert "macosx_11_0_x86_64" in x86_tags
        assert "macosx_10_9_x86_64" in x86_tags
        assert "macosx_12_6_universal2" in x86_tags

    def test_windows_platform_tags(self):
        for machine, expected in [
            ("AMD64", "win_amd64"),
            ("ARM64", "win_arm64"),
            ("x86", "win32"),
        ]:
            info = _InterpreterInfo(
                implementation="cpython",
                python_version=(3, 12),
                python_full_version="3.12.3",
                platform_system="Windows",
                platform_machine=machine,
            )
            assert manifest._platform_tags(info) == (expected,)

    def test_supported_tags_preference_order(self):
        tags = manifest._supported_tags(LINUX)
        assert tags[0] == (
            "cp312",
            "cp312",
            "manylinux_2_28_x86_64",
        )
        assert ("cp310", "abi3", "manylinux_2_28_x86_64") in tags
        assert ("cp314", "abi3", "manylinux_2_28_x86_64") not in tags
        assert ("cp311", "cp311", "manylinux_2_28_x86_64") not in tags
        assert ("py3", "none", "any") in tags
        assert tags.index(("cp312", "cp312", "manylinux_2_28_x86_64")) < tags.index(
            ("py3", "none", "any")
        )

        pypy = _InterpreterInfo(
            implementation="pypy",
            python_version=(3, 10),
            python_full_version="3.10.14",
            platform_system="Linux",
            platform_machine="x86_64",
            glibc_version=(2, 28),
        )
        pypy_tags = manifest._supported_tags(pypy)
        assert ("pp310", "pp310", "manylinux_2_28_x86_64") in pypy_tags
        assert not any(abi == "abi3" for _py, abi, _plat in pypy_tags)

    def test_wheel_filename_parse(self):
        wheel = manifest._parse_wheel_filename(
            "my_pkg-1.2.3-cp312-cp312-manylinux_2_17_x86_64.whl"
        )
        assert wheel is not None
        assert wheel.name == "my-pkg"
        assert wheel.version_text == "1.2.3"
        assert wheel.tags == (("cp312", "cp312", "manylinux_2_17_x86_64"),)

        compressed = manifest._parse_wheel_filename("demo-1.0-py2.py3-none-any.whl")
        assert compressed is not None
        assert ("py3", "none", "any") in compressed.tags

        with_build = manifest._parse_wheel_filename("demo-1.0-1-py3-none-any.whl")
        assert with_build is not None
        assert with_build.build == "1"

        assert manifest._parse_wheel_filename("demo.whl") is None
        assert manifest._parse_wheel_filename("demo-1.0.whl") is None

    @pytest.mark.parametrize(
        ("info", "expected"),
        [
            (LINUX, "demo-1.0-cp312-cp312-manylinux_2_17_x86_64.whl"),
            (
                _InterpreterInfo(
                    implementation="cpython",
                    python_version=(3, 12),
                    python_full_version="3.12.3",
                    platform_system="Linux",
                    platform_machine="aarch64",
                    musl_version=(1, 2),
                ),
                "demo-1.0-cp312-cp312-musllinux_1_2_aarch64.whl",
            ),
            (
                _InterpreterInfo(
                    implementation="cpython",
                    python_version=(3, 12),
                    python_full_version="3.12.3",
                    platform_system="Darwin",
                    platform_machine="arm64",
                    macos_version=(14, 2),
                ),
                "demo-1.0-cp312-cp312-macosx_11_0_arm64.whl",
            ),
            (
                _InterpreterInfo(
                    implementation="cpython",
                    python_version=(3, 12),
                    python_full_version="3.12.3",
                    platform_system="Windows",
                    platform_machine="AMD64",
                ),
                "demo-1.0-cp312-cp312-win_amd64.whl",
            ),
            (
                _InterpreterInfo(
                    implementation="cpython",
                    python_version=(3, 12),
                    python_full_version="3.12.3",
                    platform_system="Darwin",
                    platform_machine="x86_64",
                    macos_version=(14, 2),
                ),
                "demo-1.0-py3-none-any.whl",
            ),
        ],
    )
    def test_platform_selection_end_to_end(self, monkeypatch, info, expected):
        filenames = [
            "demo-1.0-cp312-cp312-manylinux_2_17_x86_64.whl",
            "demo-1.0-cp312-cp312-musllinux_1_2_aarch64.whl",
            "demo-1.0-cp312-cp312-macosx_11_0_arm64.whl",
            "demo-1.0-cp312-cp312-win_amd64.whl",
            "demo-1.0-py3-none-any.whl",
        ]
        fake = FakeIndex(
            {"demo": [_file(name, name="demo") for name in filenames]},
            metadata={name: _metadata("demo", "1.0") for name in filenames},
        )
        _use(monkeypatch, fake, info=info)
        result = _resolve(parse_manifest("demo==1.0"))
        assert [wheel.filename for wheel in result.wheels] == [expected]

    def test_compressed_py_tags_resolve(self, monkeypatch):
        filename = "demo-1.0-py2.py3-none-any.whl"
        fake = FakeIndex(
            {"demo": [_file(filename, name="demo")]},
            metadata={filename: _metadata("demo", "1.0")},
        )
        _use(monkeypatch, fake)
        result = _resolve(parse_manifest("demo==1.0"))
        assert result.wheels[0].filename == filename


# ---------------------------------------------------------------------------
# Resolver basics and transitive dependencies
# ---------------------------------------------------------------------------


class TestResolver:
    def test_resolves_newest_version_and_records_metadata(self, monkeypatch):
        sha10 = hashlib.sha256(b"one").hexdigest()
        sha20 = hashlib.sha256(b"two").hexdigest()
        sha21 = hashlib.sha256(b"yanked").hexdigest()
        files = {
            "demo": [
                _file(
                    "demo-1.0-py3-none-any.whl",
                    name="demo",
                    sha256=sha10,
                    size=100,
                ),
                _file(
                    "demo-2.0-py3-none-any.whl",
                    name="demo",
                    sha256=sha20,
                    size=200,
                ),
                _file(
                    "demo-2.1-py3-none-any.whl",
                    name="demo",
                    sha256=sha21,
                    size=300,
                    yanked=True,
                ),
            ]
        }
        metadata = {
            "demo-1.0-py3-none-any.whl": _metadata("demo", "1.0"),
            "demo-2.0-py3-none-any.whl": _metadata("demo", "2.0"),
            "demo-2.1-py3-none-any.whl": _metadata("demo", "2.1"),
        }
        fake = FakeIndex(files, metadata=metadata)
        _use(monkeypatch, fake)
        reqs = parse_manifest("demo>=1.0")
        result = _resolve(reqs)
        assert result.python == "3.12.3"
        assert result.implementation == "cpython"
        assert result.platform == "manylinux_2_28_x86_64"
        assert result.requirements == reqs
        assert len(result.wheels) == 1
        wheel = result.wheels[0]
        assert wheel.name == "demo"
        assert wheel.version == "2.0"
        assert wheel.filename == "demo-2.0-py3-none-any.whl"
        assert wheel.sha256 == sha20
        assert wheel.size == 200
        assert fake.list_calls == ["demo"]
        assert fake.metadata_calls == ["demo-2.0-py3-none-any.whl"]
        assert fake.wheel_calls == []

    def test_fallback_downloads_wheel_and_reads_metadata(self, monkeypatch):
        data = _wheel_zip("demo", "1.0", requires_dist=("dep>=1",))
        sha = hashlib.sha256(data).hexdigest()
        dep_sha = hashlib.sha256(b"dep").hexdigest()
        files = {
            "demo": [
                _file(
                    "demo-1.0-py3-none-any.whl",
                    name="demo",
                    size=len(data),
                    has_metadata=False,
                )
            ],
            "dep": [
                _file(
                    "dep-1.5-py3-none-any.whl",
                    name="dep",
                    sha256=dep_sha,
                    size=50,
                )
            ],
        }
        metadata = {"dep-1.5-py3-none-any.whl": _metadata("dep", "1.5")}
        fake = FakeIndex(
            files,
            metadata=metadata,
            wheels={"demo-1.0-py3-none-any.whl": data},
        )
        _use(monkeypatch, fake)
        result = _resolve(parse_manifest("demo>=1"))
        assert [wheel.name for wheel in result.wheels] == ["demo", "dep"]
        demo = result.wheels[0]
        assert demo.sha256 == sha
        assert demo.size == len(data)
        assert fake.wheel_calls == [("demo-1.0-py3-none-any.whl", Budgets().max_download_bytes)]
        assert "demo-1.0-py3-none-any.whl" in fake.metadata_calls
        dep = result.wheels[1]
        assert dep.sha256 == dep_sha
        assert dep.size == 50

    def test_fallback_hash_mismatch(self, monkeypatch):
        data = _wheel_zip("demo", "1.0")
        fake = FakeIndex(
            {
                "demo": [
                    _file(
                        "demo-1.0-py3-none-any.whl",
                        name="demo",
                        sha256="0" * 64,
                        size=len(data),
                        has_metadata=False,
                    )
                ]
            },
            wheels={"demo-1.0-py3-none-any.whl": data},
        )
        _use(monkeypatch, fake)
        with pytest.raises(ResolutionError) as exc:
            _resolve(parse_manifest("demo==1.0"))
        assert exc.value.reason == "hash_mismatch"
        assert exc.value.package == "demo"

    def test_downloaded_wheel_without_metadata_rejected(self, monkeypatch):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("demo/__init__.py", "")
        data = buffer.getvalue()
        filename = "demo-1.0-py3-none-any.whl"
        fake = FakeIndex(
            {"demo": [_file(filename, name="demo", size=len(data), has_metadata=False)]},
            wheels={filename: data},
        )
        _use(monkeypatch, fake)
        with pytest.raises(ResolutionError) as exc:
            _resolve(parse_manifest("demo==1.0"))
        assert exc.value.reason == "bad_metadata"
        assert exc.value.package == "demo"

    def test_requires_python_skips_candidate(self, monkeypatch):
        files = {
            "demo": [
                _file("demo-1.0-py3-none-any.whl", name="demo", size=10),
                _file("demo-2.0-py3-none-any.whl", name="demo", size=20),
            ]
        }
        metadata = {
            "demo-1.0-py3-none-any.whl": _metadata("demo", "1.0"),
            "demo-2.0-py3-none-any.whl": _metadata("demo", "2.0", requires_python=">=3.99"),
        }
        fake = FakeIndex(files, metadata=metadata)
        _use(monkeypatch, fake)
        result = _resolve(parse_manifest("demo>=1"))
        assert result.wheels[0].version == "1.0"

    def test_index_requires_python_skips_candidate(self, monkeypatch):
        files = {
            "demo": [
                _file(
                    "demo-1.0-py3-none-any.whl",
                    name="demo",
                    size=10,
                    requires_python=">=3.8",
                ),
                _file(
                    "demo-2.0-py3-none-any.whl",
                    name="demo",
                    size=20,
                    requires_python=">=3.99",
                ),
            ]
        }
        metadata = {
            "demo-1.0-py3-none-any.whl": _metadata("demo", "1.0"),
            "demo-2.0-py3-none-any.whl": _metadata("demo", "2.0"),
        }
        fake = FakeIndex(files, metadata=metadata)
        _use(monkeypatch, fake)
        result = _resolve(parse_manifest("demo>=1"))
        assert result.wheels[0].version == "1.0"
        assert fake.metadata_calls == ["demo-1.0-py3-none-any.whl"]

    def test_metadata_name_and_version_mismatch_rejected(self, monkeypatch):
        filename = "demo-1.0-py3-none-any.whl"
        for meta in [
            _metadata("other", "1.0"),
            _metadata("demo", "9.9"),
            _metadata("demo", "not-a-version"),
        ]:
            fake = FakeIndex(
                {"demo": [_file(filename, name="demo")]},
                metadata={filename: meta},
            )
            _use(monkeypatch, fake)
            with pytest.raises(ResolutionError) as exc:
                _resolve(parse_manifest("demo==1.0"))
            assert exc.value.reason == "bad_metadata"
            assert exc.value.package == "demo"

    def test_hash_pin_filters_wheel(self, monkeypatch):
        good = hashlib.sha256(b"good").hexdigest()
        bad = hashlib.sha256(b"bad").hexdigest()
        files = {
            "demo": [
                _file(
                    "demo-1.0-py3-none-any.whl",
                    name="demo",
                    sha256=good,
                    size=10,
                ),
                _file(
                    "demo-2.0-py3-none-any.whl",
                    name="demo",
                    sha256=bad,
                    size=20,
                ),
            ]
        }
        metadata = {
            "demo-1.0-py3-none-any.whl": _metadata("demo", "1.0"),
            "demo-2.0-py3-none-any.whl": _metadata("demo", "2.0"),
        }
        fake = FakeIndex(files, metadata=metadata)
        _use(monkeypatch, fake)
        reqs = parse_manifest(f"demo>=1 --hash=sha256:{good}")
        result = _resolve(reqs)
        assert result.wheels[0].filename == "demo-1.0-py3-none-any.whl"

    def test_hash_pin_without_match(self, monkeypatch):
        files = {
            "demo": [
                _file(
                    "demo-1.0-py3-none-any.whl",
                    name="demo",
                    sha256="a" * 64,
                )
            ]
        }
        _use(monkeypatch, FakeIndex(files))
        reqs = parse_manifest(f"demo>=1 --hash=sha256:{'b' * 64}")
        with pytest.raises(ResolutionError) as exc:
            _resolve(reqs)
        assert exc.value.reason == "no_matching_version"
        assert exc.value.package == "demo"

    def test_same_project_constraints_combine(self, monkeypatch):
        files = {
            "demo": [
                _file("demo-1.0-py3-none-any.whl", name="demo", size=10),
                _file("demo-1.5-py3-none-any.whl", name="demo", size=15),
                _file("demo-2.0-py3-none-any.whl", name="demo", size=20),
            ]
        }
        metadata = {
            f"demo-{version}-py3-none-any.whl": _metadata("demo", version)
            for version in ("1.0", "1.5", "2.0")
        }
        fake = FakeIndex(files, metadata=metadata)
        _use(monkeypatch, fake)
        result = _resolve(parse_manifest("demo>=1\ndemo<2"))
        assert result.wheels[0].version == "1.5"

    def test_conflict_root_pins(self, monkeypatch):
        files = {
            "demo": [
                _file("demo-1.0-py3-none-any.whl", name="demo", size=10),
                _file("demo-2.0-py3-none-any.whl", name="demo", size=20),
            ]
        }
        metadata = {
            f"demo-{version}-py3-none-any.whl": _metadata("demo", version)
            for version in ("1.0", "2.0")
        }
        _use(monkeypatch, FakeIndex(files, metadata=metadata))
        with pytest.raises(ResolutionError) as exc:
            _resolve(parse_manifest("demo==1.0\ndemo==2.0"))
        assert exc.value.reason == "conflict"
        assert exc.value.package == "demo"

    def test_conflict_transitive(self, monkeypatch):
        specs = {
            "a-lib": ("1.0", ("shared==2.0",)),
            "b-lib": ("1.0", ("shared==1.0",)),
            "shared": ("2.0", ()),
        }
        files = {
            "a-lib": [_file("a_lib-1.0-py3-none-any.whl", name="a-lib", size=10)],
            "b-lib": [_file("b_lib-1.0-py3-none-any.whl", name="b-lib", size=10)],
            "shared": [
                _file("shared-1.0-py3-none-any.whl", name="shared", size=10),
                _file("shared-2.0-py3-none-any.whl", name="shared", size=10),
            ],
        }
        metadata = {
            "a_lib-1.0-py3-none-any.whl": _metadata(
                "a-lib", "1.0", requires_dist=specs["a-lib"][1]
            ),
            "b_lib-1.0-py3-none-any.whl": _metadata(
                "b-lib", "1.0", requires_dist=specs["b-lib"][1]
            ),
            "shared-1.0-py3-none-any.whl": _metadata("shared", "1.0"),
            "shared-2.0-py3-none-any.whl": _metadata("shared", "2.0"),
        }
        _use(monkeypatch, FakeIndex(files, metadata=metadata))
        with pytest.raises(ResolutionError) as exc:
            _resolve(parse_manifest("a-lib\nb-lib"))
        assert exc.value.reason == "conflict"
        assert exc.value.package == "shared"

    def test_transitive_resolution_extras_and_markers(self, monkeypatch):
        files = {
            "app": [_file("app-1.0-py3-none-any.whl", name="app", size=10)],
            "fast-lib": [_file("fast_lib-1.0-py3-none-any.whl", name="fast-lib", size=10)],
            "base-lib": [_file("base_lib-1.0-py3-none-any.whl", name="base-lib", size=10)],
            "win-lib": [_file("win_lib-1.0-py3-none-any.whl", name="win-lib", size=10)],
            "nested-lib": [_file("nested_lib-1.0-py3-none-any.whl", name="nested-lib", size=10)],
        }
        metadata = {
            "app-1.0-py3-none-any.whl": _metadata(
                "app",
                "1.0",
                requires_dist=(
                    'fast-lib>=1; extra == "fast"',
                    "base-lib>=1",
                    'win-lib>=1; sys_platform == "win32"',
                ),
            ),
            "fast_lib-1.0-py3-none-any.whl": _metadata(
                "fast-lib", "1.0", requires_dist=("nested-lib>=1",)
            ),
            "base_lib-1.0-py3-none-any.whl": _metadata("base-lib", "1.0"),
            "win_lib-1.0-py3-none-any.whl": _metadata("win-lib", "1.0"),
            "nested_lib-1.0-py3-none-any.whl": _metadata("nested-lib", "1.0"),
        }
        _use(monkeypatch, FakeIndex(files, metadata=metadata))

        base = _resolve(parse_manifest("app>=1"))
        assert [wheel.name for wheel in base.wheels] == ["app", "base-lib"]

        with_extra = _resolve(parse_manifest("app[fast]>=1"))
        assert [wheel.name for wheel in with_extra.wheels] == [
            "app",
            "base-lib",
            "fast-lib",
            "nested-lib",
        ]

    def test_transitive_extra_propagates(self, monkeypatch):
        files = {
            "app": [_file("app-1.0-py3-none-any.whl", name="app", size=10)],
            "lib": [_file("lib-1.0-py3-none-any.whl", name="lib", size=10)],
            "featured": [_file("featured-1.0-py3-none-any.whl", name="featured", size=10)],
        }
        metadata = {
            "app-1.0-py3-none-any.whl": _metadata("app", "1.0", requires_dist=("lib[fast]>=1",)),
            "lib-1.0-py3-none-any.whl": _metadata(
                "lib",
                "1.0",
                requires_dist=('featured>=1; extra == "fast"',),
            ),
            "featured-1.0-py3-none-any.whl": _metadata("featured", "1.0"),
        }
        _use(monkeypatch, FakeIndex(files, metadata=metadata))
        result = _resolve(parse_manifest("app"))
        assert [wheel.name for wheel in result.wheels] == [
            "app",
            "featured",
            "lib",
        ]

    def test_transitive_direct_url_refused(self, monkeypatch):
        files = {"app": [_file("app-1.0-py3-none-any.whl", name="app", size=10)]}
        metadata = {
            "app-1.0-py3-none-any.whl": _metadata(
                "app",
                "1.0",
                requires_dist=("evil @ https://example.invalid/evil.whl",),
            )
        }
        _use(monkeypatch, FakeIndex(files, metadata=metadata))
        with pytest.raises(ResolutionError) as exc:
            _resolve(parse_manifest("app"))
        assert exc.value.reason == "url"
        assert exc.value.package == "evil"

    @pytest.mark.parametrize(
        "files",
        [
            {},
            {"demo": []},
            {"demo": [_file("demo-1.0.tar.gz", name="demo")]},
            {"demo": [_file("demo-1.0-py3-none-any.whl", name="demo", yanked=True)]},
            {"demo": [_file("demo-1.0-cp312-cp312-win_amd64.whl", name="demo")]},
        ],
    )
    def test_no_wheel_refused(self, monkeypatch, files):
        _use(monkeypatch, FakeIndex(files))
        with pytest.raises(ResolutionError) as exc:
            _resolve(parse_manifest("demo>=1"))
        assert exc.value.reason == "no_wheel"
        assert exc.value.package == "demo"

    def test_no_matching_version(self, monkeypatch):
        files = {"demo": [_file("demo-1.0-py3-none-any.whl", name="demo", size=10)]}
        metadata = {"demo-1.0-py3-none-any.whl": _metadata("demo", "1.0")}
        _use(monkeypatch, FakeIndex(files, metadata=metadata))
        with pytest.raises(ResolutionError) as exc:
            _resolve(parse_manifest("demo>=2"))
        assert exc.value.reason == "no_matching_version"
        assert exc.value.package == "demo"

    def test_empty_requirements(self, monkeypatch):
        fake = FakeIndex({})
        _use(monkeypatch, fake)
        result = _resolve(())
        assert result.wheels == ()
        assert fake.list_calls == []

    def test_max_packages_budget(self, monkeypatch):
        files = {
            "a": [_file("a-1.0-py3-none-any.whl", name="a", size=10)],
            "b": [_file("b-1.0-py3-none-any.whl", name="b", size=10)],
        }
        metadata = {
            "a-1.0-py3-none-any.whl": _metadata("a", "1.0"),
            "b-1.0-py3-none-any.whl": _metadata("b", "1.0"),
        }
        _use(monkeypatch, FakeIndex(files, metadata=metadata))
        with pytest.raises(BudgetExceeded) as exc:
            _resolve(parse_manifest("a\nb"), budgets=Budgets(max_packages=1))
        assert exc.value.reason == "max_packages"
        assert exc.value.package == "b"

    def test_max_download_bytes_budget(self, monkeypatch):
        files = {
            "demo": [
                _file(
                    "demo-1.0-py3-none-any.whl",
                    name="demo",
                    size=1000,
                )
            ]
        }
        metadata = {"demo-1.0-py3-none-any.whl": _metadata("demo", "1.0")}
        _use(monkeypatch, FakeIndex(files, metadata=metadata))
        with pytest.raises(BudgetExceeded) as exc:
            _resolve(
                parse_manifest("demo"),
                budgets=Budgets(max_download_bytes=500),
            )
        assert exc.value.reason == "max_download_bytes"
        assert exc.value.package == "demo"

    def test_install_timeout_budget(self, monkeypatch):
        ticks = iter([0.0] + [100.0] * 100)
        monkeypatch.setattr(manifest, "_clock", lambda: next(ticks))
        fake = FakeIndex({})
        _use(monkeypatch, fake)
        with pytest.raises(BudgetExceeded) as exc:
            _resolve(parse_manifest("demo"), budgets=Budgets(install_timeout=10.0))
        assert exc.value.reason == "timeout"
        assert fake.list_calls == []


# ---------------------------------------------------------------------------
# Index helpers
# ---------------------------------------------------------------------------


class TestIndexHelpers:
    def test_validate_index_url(self):
        assert manifest._validate_index_url(None) == "https://pypi.org/simple/"
        assert (
            manifest._validate_index_url("https://index.invalid/simple")
            == "https://index.invalid/simple/"
        )
        assert (
            manifest._validate_index_url("http://localhost:8080/simple")
            == "http://localhost:8080/simple/"
        )
        assert (
            manifest._validate_index_url("http://127.0.0.1:8080/simple")
            == "http://127.0.0.1:8080/simple/"
        )
        for bad in [
            "http://index.invalid/simple",
            "ftp://index.invalid/simple",
            "not-a-url",
        ]:
            with pytest.raises(ResolutionError) as exc:
                manifest._validate_index_url(bad)
            assert exc.value.reason == "insecure_index"

    def test_http_index_constructor_rejects_plain_http(self):
        with pytest.raises(ResolutionError) as exc:
            manifest.HttpIndex("http://example.invalid/simple/")
        assert exc.value.reason == "insecure_index"
        manifest.HttpIndex("https://index.invalid/simple")

    def test_fetch_metadata_none_when_not_exposed(self):
        index = manifest.HttpIndex("https://index.invalid/simple")
        file = _file("demo-1.0-py3-none-any.whl", name="demo", has_metadata=False)
        assert index.fetch_metadata(file) is None

    def test_parse_simple_json(self):
        sha = "a" * 64
        body = json.dumps(
            {
                "files": [
                    {
                        "filename": "demo-1.0-py3-none-any.whl",
                        "url": "../../packages/demo-1.0-py3-none-any.whl",
                        "hashes": {"sha256": sha},
                        "size": 123,
                        "requires-python": ">=3.8",
                        "core-metadata": {"sha256": "b" * 64},
                        "yanked": False,
                    },
                    {
                        "filename": "demo-1.0.tar.gz",
                        "url": "../../packages/demo-1.0.tar.gz",
                        "hashes": {},
                    },
                ]
            }
        ).encode()
        files = manifest._parse_simple_json(
            body,
            base_url="https://index.invalid/simple/demo/",
            package="demo",
        )
        assert len(files) == 2
        first = files[0]
        assert first.filename == "demo-1.0-py3-none-any.whl"
        assert first.url == "https://index.invalid/packages/demo-1.0-py3-none-any.whl"
        assert first.sha256 == sha
        assert first.size == 123
        assert first.requires_python == ">=3.8"
        assert first.has_metadata is True
        assert first.yanked is False
        assert files[1].filename == "demo-1.0.tar.gz"

    def test_parse_simple_html(self):
        sha = "b" * 64
        body = (
            "<html><body>"
            '<a href="../../packages/demo-2.0-py3-none-any.whl#sha256='
            + sha
            + '" data-requires-python="&gt;=3.9" data-core-metadata="sha256='
            + "c" * 64
            + '">demo-2.0-py3-none-any.whl</a>'
            '<a data-yanked href="x/demo-3.0.tar.gz">sdist</a>'
            "</body></html>"
        ).encode()
        files = manifest._parse_simple_html(
            body,
            base_url="https://index.invalid/simple/demo/",
            package="demo",
        )
        assert len(files) == 2
        first = files[0]
        assert first.filename == "demo-2.0-py3-none-any.whl"
        assert first.url == "https://index.invalid/packages/demo-2.0-py3-none-any.whl"
        assert first.sha256 == sha
        assert first.requires_python == ">=3.9"
        assert first.has_metadata is True
        assert first.yanked is False
        second = files[1]
        assert second.filename == "demo-3.0.tar.gz"
        assert second.yanked is True
        assert second.has_metadata is False

    def test_redirect_handler_refuses_off_host_and_plain_http(self):
        handler = manifest._SameHostRedirectHandler("index.invalid")
        request = SimpleNamespace(full_url="https://index.invalid/simple/demo/")
        with pytest.raises(ResolutionError) as exc:
            handler.redirect_request(request, None, 302, "Found", None, "https://evil.invalid/x")
        assert exc.value.reason == "redirect"
        with pytest.raises(ResolutionError) as exc:
            handler.redirect_request(request, None, 302, "Found", None, "http://index.invalid/x")
        assert exc.value.reason == "redirect"


# ---------------------------------------------------------------------------
# Offline wheelhouse
# ---------------------------------------------------------------------------


class TestWheelhouse:
    def test_offline_resolution_reads_local_wheels(self, monkeypatch, tmp_path):
        demo20 = _wheel_zip(
            "demo",
            "2.0",
            requires_dist=("dep>=1",),
            requires_python=">=3.12",
        )
        demo30 = _wheel_zip("demo", "3.0", requires_python=">=3.99")
        demo10 = _wheel_zip("demo", "1.0")
        dep = _wheel_zip("dep", "1.5")
        _write_wheel(tmp_path, "demo-2.0-py3-none-any.whl", demo20)
        _write_wheel(tmp_path, "demo-3.0-py3-none-any.whl", demo30)
        _write_wheel(tmp_path, "demo-1.0-py3-none-any.whl", demo10)
        _write_wheel(tmp_path, "dep-1.5-py3-none-any.whl", dep)
        (tmp_path / "demo-4.0.tar.gz").write_bytes(b"not a wheel")

        monkeypatch.setattr(manifest, "_current_interpreter_info", lambda: LINUX)

        def _no_network(index_url):
            raise AssertionError("network index must not be built")

        monkeypatch.setattr(manifest, "_make_index", _no_network)

        result = resolve(
            parse_manifest("demo>=1"),
            index_url="https://index.invalid/simple/",
            budgets=Budgets(),
            offline_wheelhouse=str(tmp_path),
        )
        assert [wheel.filename for wheel in result.wheels] == [
            "demo-2.0-py3-none-any.whl",
            "dep-1.5-py3-none-any.whl",
        ]
        demo_wheel = result.wheels[0]
        assert demo_wheel.sha256 == hashlib.sha256(demo20).hexdigest()
        assert demo_wheel.size == len(demo20)
        assert demo_wheel.version == "2.0"
        dep_wheel = result.wheels[1]
        assert dep_wheel.sha256 == hashlib.sha256(dep).hexdigest()
        assert dep_wheel.size == len(dep)

    def test_wheelhouse_no_wheel(self, monkeypatch, tmp_path):
        monkeypatch.setattr(manifest, "_current_interpreter_info", lambda: LINUX)
        (tmp_path / "demo-1.0.tar.gz").write_bytes(b"sdist")
        with pytest.raises(ResolutionError) as exc:
            resolve(
                parse_manifest("demo"),
                index_url=None,
                budgets=Budgets(),
                offline_wheelhouse=str(tmp_path),
            )
        assert exc.value.reason == "no_wheel"
        assert exc.value.package == "demo"

    def test_wheelhouse_missing_directory(self):
        with pytest.raises(ResolutionError) as exc:
            resolve(
                parse_manifest("demo"),
                index_url=None,
                budgets=Budgets(),
                offline_wheelhouse="/nonexistent/codecell-wheelhouse",
            )
        assert exc.value.reason == "wheelhouse"

    def test_wheelhouse_respects_budget(self, monkeypatch, tmp_path):
        data = _wheel_zip("demo", "1.0")
        _write_wheel(tmp_path, "demo-1.0-py3-none-any.whl", data)
        monkeypatch.setattr(manifest, "_current_interpreter_info", lambda: LINUX)
        with pytest.raises(BudgetExceeded) as exc:
            resolve(
                parse_manifest("demo"),
                index_url=None,
                budgets=Budgets(max_download_bytes=len(data) - 1),
                offline_wheelhouse=str(tmp_path),
            )
        assert exc.value.reason == "max_download_bytes"
        assert exc.value.package == "demo"
