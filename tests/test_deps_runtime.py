"""Integration tests for dependency environments wired into execute() (#43).

These tests are CI-only and are not run on a developer laptop.  They use a
hand-built local wheelhouse, a monkeypatched resolver index, and temporary
cache directories; no test contacts the network.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import platform
import sys
import sysconfig
import zipfile
from pathlib import Path

import pytest

import codecell._deps_manifest as deps_manifest
import codecell._deps_runtime as deps_runtime
from codecell import (
    IpcSubprocessRuntime,
    ManifestRejected,
    NullValidator,
    OfflineMiss,
    SubprocessRuntime,
    configure_dependencies,
    describe_environment,
    describe_for_tool_description,
    get_dependency_config,
)
from codecell._deps_env import NetworkWheelSource
from codecell._deps_integrity import UNVERIFIABLE, VERIFIED, IntegrityError
from codecell._deps_manifest import WheelhouseIndex
from codecell._deps_types import DependencyError, ResolvedSet, ResolvedWheel

_ENV_VARS = (
    "CODECELL_CACHE_DIR",
    "CODECELL_OFFLINE",
    "CODECELL_INDEX_URL",
    "CODECELL_WHEELHOUSE",
    "CODECELL_ENTRY_IDLE_TTL",
    "CODECELL_CACHE_TTL",
    "CODECELL_CACHE_MAX_BYTES",
    "CODECELL_SWEEP_INTERVAL",
    "CODECELL_MAX_PACKAGES",
    "CODECELL_MAX_DOWNLOAD_BYTES",
    "CODECELL_MAX_UNPACKED_BYTES",
    "CODECELL_INSTALL_TIMEOUT",
)


def _ensurepip_available() -> bool:
    try:
        return (
            importlib.util.find_spec("ensurepip") is not None
            and importlib.util.find_spec("ensurepip._bundled") is not None
            and importlib.util.find_spec("venv") is not None
        )
    except (ImportError, ValueError):
        return False


requires_provision = pytest.mark.skipif(
    not _ensurepip_available(), reason="venv/ensurepip is unavailable"
)


@pytest.fixture(autouse=True)
def _isolated_runtime_config(monkeypatch: pytest.MonkeyPatch):
    for name in _ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    deps_runtime._reset_for_tests()
    monkeypatch.setattr(deps_runtime, "verify_codecell_files", lambda **kwargs: VERIFIED)
    yield
    deps_runtime._reset_for_tests()


def _make_wheel(
    wheelhouse: Path,
    *,
    name: str = "mymod",
    version: str = "1.0.0",
    module: str | None = None,
    body: str = "X = 42\n",
) -> ResolvedWheel:
    mod = module or name
    filename = f"{name}-{version}-py3-none-any.whl"
    dist_info = f"{name}-{version}.dist-info"
    members = {
        f"{mod}.py": body,
        f"{dist_info}/METADATA": f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n",
        f"{dist_info}/WHEEL": (
            "Wheel-Version: 1.0\nGenerator: codecell-tests\nRoot-Is-Purelib: true\n"
            "Tag: py3-none-any\n"
        ),
    }
    record_names = [*members, f"{dist_info}/RECORD"]
    members[f"{dist_info}/RECORD"] = "".join(f"{entry},,\n" for entry in record_names)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for member_name, content in members.items():
            archive.writestr(member_name, content)
    raw = buffer.getvalue()
    wheelhouse.mkdir(parents=True, exist_ok=True)
    path = wheelhouse / filename
    path.write_bytes(raw)
    return ResolvedWheel(
        name=name,
        version=version,
        filename=filename,
        sha256=hashlib.sha256(raw).hexdigest(),
        size=len(raw),
        url=str(path),
    )


def _configure_online(
    monkeypatch: pytest.MonkeyPatch, *, wheelhouse: Path, cache: Path, **kwargs: object
):
    config = configure_dependencies(cache_dir=str(cache), wheelhouse=str(wheelhouse), **kwargs)
    monkeypatch.setattr(
        deps_manifest, "_make_index", lambda index_url: WheelhouseIndex(str(wheelhouse))
    )
    return config


def _lease_markers(cache: Path) -> list[Path]:
    envs = cache / "envs"
    if not envs.exists():
        return []
    return [path for path in envs.glob("*/inuse/*") if path.is_file() or path.is_symlink()]


def test_configure_dependencies_once_second_call_raises(monkeypatch, tmp_path: Path) -> None:
    first = tmp_path / "first-cache"
    second = tmp_path / "second-cache"
    monkeypatch.setenv("CODECELL_CACHE_DIR", str(first))
    config = configure_dependencies()
    assert config.cache_dir == str(first)

    monkeypatch.setenv("CODECELL_CACHE_DIR", str(second))
    monkeypatch.setenv("CODECELL_OFFLINE", "1")
    monkeypatch.setenv("CODECELL_INDEX_URL", "https://index.example.invalid/simple/")

    assert get_dependency_config() is config
    assert get_dependency_config().cache_dir == str(first)
    assert get_dependency_config().offline is False
    assert get_dependency_config().index_url is None
    with pytest.raises((DependencyError, RuntimeError)):
        configure_dependencies(offline=True)


def test_first_dependency_use_loads_config_once(monkeypatch, tmp_path: Path) -> None:
    first = tmp_path / "first-cache"
    second = tmp_path / "second-cache"
    monkeypatch.setenv("CODECELL_CACHE_DIR", str(first))
    config = get_dependency_config()
    assert config.cache_dir == str(first)
    monkeypatch.setenv("CODECELL_CACHE_DIR", str(second))
    assert get_dependency_config() is config
    assert get_dependency_config().cache_dir == str(first)


@requires_provision
def test_online_subprocess_imports_wheel(monkeypatch, tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    cache = tmp_path / "cache"
    _make_wheel(wheelhouse)
    _configure_online(monkeypatch, wheelhouse=wheelhouse, cache=cache)

    runtime = SubprocessRuntime(NullValidator("python"))
    result = runtime.execute(
        "import mymod\nprint(mymod.X)\n",
        timeout=60,
        dependencies="mymod==1.0.0",
    )
    assert result.return_code == 0, result.stderr
    assert result.stdout.strip() == "42"
    assert _lease_markers(cache) == []


@requires_provision
def test_online_ipc_imports_wheel_and_calls_tool(monkeypatch, tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    cache = tmp_path / "cache"
    _make_wheel(wheelhouse)
    _configure_online(monkeypatch, wheelhouse=wheelhouse, cache=cache)

    runtime = IpcSubprocessRuntime(NullValidator("python"))
    result = runtime.execute(
        "import mymod\nprint(add(mymod.X, 1))\n",
        namespace={"add": lambda a, b: a + b},
        timeout=60,
        dependencies="mymod==1.0.0",
    )
    assert result.return_code == 0, result.stderr
    assert result.stdout.strip() == "43"
    assert _lease_markers(cache) == []


@requires_provision
@pytest.mark.parametrize("runtime_cls", [SubprocessRuntime, IpcSubprocessRuntime])
def test_execution_context_options_work_with_dependencies(
    monkeypatch, tmp_path: Path, runtime_cls
) -> None:
    wheelhouse = tmp_path / "wheels"
    cache = tmp_path / "cache"
    workspace = tmp_path / "work"
    _make_wheel(wheelhouse)
    _configure_online(monkeypatch, wheelhouse=wheelhouse, cache=cache)

    code = (
        "import os, sys, mymod\n"
        "print(mymod.X)\n"
        "print(os.environ.get('MYVAR'))\n"
        f"print(os.path.realpath(os.getcwd()) == {os.path.realpath(workspace)!r})\n"
        "print(sys.stdin.read().strip())\n"
    )
    runtime = runtime_cls(NullValidator("python"))
    result = runtime.execute(
        code,
        timeout=60,
        env={**os.environ, "MYVAR": "present"},
        workspace=workspace,
        stdin="hello\n",
        dependencies="mymod==1.0.0",
    )
    assert result.return_code == 0, result.stderr
    assert result.stdout.splitlines() == ["42", "present", "True", "hello"]


@requires_provision
@pytest.mark.parametrize("runtime_cls", [SubprocessRuntime, IpcSubprocessRuntime])
def test_timeout_releases_lease_and_kills_group(monkeypatch, tmp_path: Path, runtime_cls) -> None:
    wheelhouse = tmp_path / "wheels"
    cache = tmp_path / "cache"
    _make_wheel(wheelhouse)
    _configure_online(monkeypatch, wheelhouse=wheelhouse, cache=cache)

    runtime = runtime_cls(NullValidator("python"))
    result = runtime.execute(
        "import time\ntime.sleep(60)\n",
        timeout=0.5,
        dependencies="mymod==1.0.0",
    )
    assert result.timed_out is True
    assert result.return_code == -1
    assert _lease_markers(cache) == []


def test_offline_miss_makes_no_network_call(monkeypatch, tmp_path: Path) -> None:
    cache = tmp_path / "cache"
    configure_dependencies(cache_dir=str(cache), offline=True)

    def _no_index(index_url):
        raise AssertionError("network index must not be built in offline mode")

    monkeypatch.setattr(deps_manifest, "_make_index", _no_index)
    runtime = SubprocessRuntime(NullValidator("python"))
    with pytest.raises(OfflineMiss):
        runtime.execute("print(1)\n", dependencies="ghost==1.0.0")
    assert _lease_markers(cache) == []


@requires_provision
def test_offline_cache_hit_after_online_run_and_manifest_index(
    monkeypatch, tmp_path: Path
) -> None:
    wheelhouse = tmp_path / "wheels"
    cache = tmp_path / "cache"
    wheel = _make_wheel(wheelhouse)
    config = _configure_online(monkeypatch, wheelhouse=wheelhouse, cache=cache)

    runtime = SubprocessRuntime(NullValidator("python"))
    first = runtime.execute(
        "import mymod\nprint(mymod.X)\n",
        timeout=60,
        dependencies="mymod==1.0.0",
    )
    assert first.return_code == 0, first.stderr
    assert first.stdout.strip() == "42"

    expected_path = Path(
        deps_runtime._manifest_index_path(config, "mymod==1.0.0", "requirements", None)
    )
    entries = list((cache / "manifests").glob("*.json"))
    assert entries == [expected_path]
    payload = json.loads(expected_path.read_text(encoding="utf-8"))
    assert payload["python"] == platform.python_version()
    assert payload["implementation"] == sys.implementation.name.lower()
    assert payload["platform"] == sysconfig.get_platform().replace("-", "_").lower()
    assert payload["wheels"][0]["name"] == wheel.name
    assert payload["wheels"][0]["version"] == wheel.version
    assert payload["wheels"][0]["filename"] == wheel.filename
    assert payload["wheels"][0]["sha256"] == wheel.sha256
    assert "created" in payload and "last_used" in payload
    other_path = deps_runtime._manifest_index_path(config, "mymod==2.0.0", "requirements", None)
    assert other_path != str(expected_path)

    deps_runtime._reset_for_tests()
    configure_dependencies(cache_dir=str(cache), offline=True)
    monkeypatch.setattr(
        deps_manifest,
        "_make_index",
        lambda index_url: pytest.fail("offline cache hit must not touch the index"),
    )
    second = runtime.execute(
        "import mymod\nprint(mymod.X)\n",
        timeout=60,
        dependencies="mymod==1.0.0",
    )
    assert second.return_code == 0, second.stderr
    assert second.stdout.strip() == "42"
    assert _lease_markers(cache) == []


@pytest.mark.parametrize("runtime_cls", [SubprocessRuntime, IpcSubprocessRuntime])
def test_non_python_validator_with_dependencies_raises(runtime_cls) -> None:
    runtime = runtime_cls(NullValidator("bash"))
    with pytest.raises((NotImplementedError, ValueError)):
        runtime.execute("echo hi\n", dependencies="pkg==1.0")


@pytest.mark.parametrize("runtime_cls", [SubprocessRuntime, IpcSubprocessRuntime])
def test_invalid_manifest_raises_manifest_rejected(runtime_cls) -> None:
    runtime = runtime_cls(NullValidator("python"))
    with pytest.raises(ManifestRejected):
        runtime.execute(
            "print(1)\n",
            dependencies="pkg @ https://example.com/pkg-1.0-py3-none-any.whl",
        )


def test_description_reports_real_interpreter_and_resolved_wheels(
    monkeypatch, tmp_path: Path
) -> None:
    wheelhouse = tmp_path / "wheels"
    cache = tmp_path / "cache"
    wheel = _make_wheel(wheelhouse)
    configure_dependencies(cache_dir=str(cache), wheelhouse=str(wheelhouse))
    monkeypatch.setattr(
        deps_manifest, "_make_index", lambda index_url: WheelhouseIndex(str(wheelhouse))
    )

    text = describe_environment("mymod==1.0.0")
    assert platform.python_version() in text
    assert "mymod==1.0.0" in text
    assert wheel.filename in text
    assert not (cache / "envs").exists()

    plain = describe_environment()
    assert platform.python_version() in plain

    compact = describe_for_tool_description("mymod==1.0.0")
    assert "mymod==1.0.0" in compact
    assert wheel.filename in compact
    assert not (cache / "envs").exists()


@requires_provision
def test_unverifiable_codecell_warns_and_continues(monkeypatch, tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    cache = tmp_path / "cache"
    _make_wheel(wheelhouse)
    _configure_online(monkeypatch, wheelhouse=wheelhouse, cache=cache)
    monkeypatch.setattr(deps_runtime, "verify_codecell_files", lambda **kwargs: UNVERIFIABLE)

    runtime = SubprocessRuntime(NullValidator("python"))
    with pytest.warns(RuntimeWarning, match="cannot be verified"):
        result = runtime.execute(
            "import mymod\nprint(mymod.X)\n",
            timeout=60,
            dependencies="mymod==1.0.0",
        )
    assert result.return_code == 0, result.stderr
    assert result.stdout.strip() == "42"


def test_codecell_integrity_mismatch_fails_closed_before_provisioning(
    monkeypatch, tmp_path: Path
) -> None:
    wheelhouse = tmp_path / "wheels"
    cache = tmp_path / "cache"
    _make_wheel(wheelhouse)
    _configure_online(monkeypatch, wheelhouse=wheelhouse, cache=cache)

    def _tampered(**kwargs: object):
        raise IntegrityError("hash mismatch for codecell file", reason="mismatch")

    monkeypatch.setattr(deps_runtime, "verify_codecell_files", _tampered)
    monkeypatch.setattr(
        deps_runtime,
        "EnvironmentCache",
        lambda *args, **kwargs: pytest.fail("provisioning must not start"),
    )
    runtime = SubprocessRuntime(NullValidator("python"))
    with pytest.raises(IntegrityError):
        runtime.execute("print(1)\n", dependencies="mymod==1.0.0")
    assert not (cache / "envs").exists()


@requires_provision
def test_manifest_index_write_failure_releases_lease(monkeypatch, tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    cache = tmp_path / "cache"
    _make_wheel(wheelhouse)
    _configure_online(monkeypatch, wheelhouse=wheelhouse, cache=cache)

    def _fail_write(*args: object, **kwargs: object):
        raise DependencyError("disk full", reason="manifest-index-failed")

    monkeypatch.setattr(deps_runtime, "_write_manifest_index", _fail_write)
    runtime = SubprocessRuntime(NullValidator("python"))
    with pytest.raises(DependencyError):
        runtime.execute(
            "import mymod\nprint(mymod.X)\n",
            timeout=60,
            dependencies="mymod==1.0.0",
        )
    assert _lease_markers(cache) == []


def test_manifest_index_write_is_atomic_on_failure(monkeypatch, tmp_path: Path) -> None:
    cache = tmp_path / "cache"
    config = configure_dependencies(cache_dir=str(cache))
    resolved = ResolvedSet(
        python=platform.python_version(),
        implementation=sys.implementation.name.lower(),
        platform=sysconfig.get_platform().replace("-", "_").lower(),
        wheels=(),
    )
    path = Path(deps_runtime._manifest_index_path(config, "mymod==1.0.0", "requirements", None))

    def _boom(src: str, dst: str) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(deps_runtime.os, "replace", _boom)
    with pytest.raises(DependencyError) as excinfo:
        deps_runtime._write_manifest_index(config, str(path), resolved)
    assert excinfo.value.reason == "manifest-index-failed"
    manifests_dir = path.parent
    assert not list(manifests_dir.glob(".manifest-*.tmp"))
    assert not path.exists()


def test_network_wheel_source_reuses_url_policy_and_requires_digest(tmp_path: Path) -> None:
    source = NetworkWheelSource()
    destination = str(tmp_path / "downloads")
    insecure = ResolvedWheel(
        name="pkg",
        version="1.0",
        filename="pkg-1.0-py3-none-any.whl",
        sha256="a" * 64,
        url="http://example.com/pkg-1.0-py3-none-any.whl",
    )
    with pytest.raises(DependencyError) as excinfo:
        source.fetch(insecure, destination)
    assert excinfo.value.reason == "insecure_url"

    no_digest = ResolvedWheel(
        name="pkg",
        version="1.0",
        filename="pkg-1.0-py3-none-any.whl",
        sha256="",
        url="https://example.com/pkg-1.0-py3-none-any.whl",
    )
    with pytest.raises(DependencyError) as excinfo:
        source.fetch(no_digest, destination)
    assert excinfo.value.reason == "no_digest"

    no_url = ResolvedWheel(
        name="pkg",
        version="1.0",
        filename="pkg-1.0-py3-none-any.whl",
        sha256="a" * 64,
        url="",
    )
    with pytest.raises(DependencyError) as excinfo:
        source.fetch(no_url, destination)
    assert excinfo.value.reason == "no-wheel-url"
