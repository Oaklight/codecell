"""Integration tests for dependency environments wired into execute() (#43).

These tests are CI-only and are not run on a developer laptop.  They use a
hand-built local wheelhouse, a monkeypatched resolver index, and temporary
cache directories; no test contacts the network.
"""

from __future__ import annotations

import hashlib
import http.client
import importlib.util
import io
import json
import os
import platform
import subprocess
import sys
import sysconfig
import threading
import types
import warnings
import zipfile
from pathlib import Path

import pytest

import codecell.deps._deps_env as deps_env
import codecell.deps._deps_manifest as deps_manifest
import codecell.deps._deps_runtime as deps_runtime
import codecell.ipc._ipc_bootstrap as ipc_bootstrap
import codecell.runtime._runtime as runtime_module
from codecell import (
    ConfigurationSealedError,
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
from codecell.deps._deps_env import (
    NetworkWheelSource,
    _resolved_matches_runtime,
)
from codecell.deps._deps_integrity import UNVERIFIABLE, VERIFIED, IntegrityError
from codecell.deps._deps_manifest import WheelhouseIndex
from codecell.deps._deps_types import (
    BudgetExceeded,
    DependencyError,
    ResolutionError,
    ResolvedSet,
    ResolvedWheel,
)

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


# ---------------------------------------------------------------------------
# Review hardening: sealed cache root, manifest-index policy and validation,
# offline mapping, lease marker lifetime, and helper behaviour.
# ---------------------------------------------------------------------------


def test_default_cache_root_is_sealed_against_later_env_mutation(monkeypatch, tmp_path):
    home = tmp_path / "home"
    other_home = tmp_path / "other-home"
    xdg = tmp_path / "xdg"
    local = tmp_path / "local"
    monkeypatch.delenv("CODECELL_CACHE_DIR", raising=False)
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    config = configure_dependencies()
    if sys.platform.startswith("win"):
        expected = os.path.abspath(str(local / "codecell" / "Cache"))
    elif sys.platform == "darwin":
        expected = os.path.abspath(str(home / "Library" / "Caches" / "codecell"))
    else:
        expected = os.path.abspath(str(home / ".cache" / "codecell"))
    assert config.cache_dir == expected
    monkeypatch.setenv("HOME", str(other_home))
    monkeypatch.setenv("USERPROFILE", str(other_home))
    monkeypatch.setenv("XDG_CACHE_HOME", str(xdg))
    monkeypatch.setenv("CODECELL_CACHE_DIR", str(tmp_path / "changed"))
    assert deps_runtime._cache_root(config) == expected
    path = deps_runtime._manifest_index_path(config, "mymod==1.0.0", "requirements", None)
    assert path.startswith(expected + os.sep)
    assert get_dependency_config().cache_dir == expected


def test_manifest_index_key_includes_abi_libc_free_threaded_and_pypy(monkeypatch, tmp_path):
    config = configure_dependencies(cache_dir=str(tmp_path / "cache"))
    base = dict(deps_env._runtime_key_inputs())
    monkeypatch.setattr(deps_env, "_runtime_key_inputs", lambda: dict(base))
    baseline = deps_runtime._manifest_index_path(config, "mymod==1.0.0", "requirements", None)
    variants = {
        "abi": f"{base['abi']}-variant",
        "libc": f"{base['libc']}-variant",
        "free_threaded": not bool(base["free_threaded"]),
        "pypy_abi": f"{base['pypy_abi']}-variant",
    }
    for field, value in variants.items():
        modified = dict(base)
        modified[field] = value
        monkeypatch.setattr(deps_env, "_runtime_key_inputs", lambda data=modified: dict(data))
        path = deps_runtime._manifest_index_path(config, "mymod==1.0.0", "requirements", None)
        assert path != baseline, field


def test_resolved_matches_runtime_rejects_incompatible_wheel_tags() -> None:
    platform_tag = sysconfig.get_platform().replace("-", "_").lower()
    bad = ResolvedSet(
        python=platform.python_version(),
        implementation=sys.implementation.name,
        platform=platform_tag,
        wheels=(
            ResolvedWheel(
                name="pkg",
                version="1.0",
                filename="pkg-1.0-py3-none-plan9_x86_64.whl",
                sha256="a" * 64,
            ),
        ),
    )
    assert not _resolved_matches_runtime(bad)
    good = ResolvedSet(
        python=platform.python_version(),
        implementation=sys.implementation.name,
        platform=platform_tag,
        wheels=(
            ResolvedWheel(
                name="pkg",
                version="1.0",
                filename="pkg-1.0-py3-none-any.whl",
                sha256="a" * 64,
            ),
        ),
    )
    assert _resolved_matches_runtime(good)


def test_manifest_index_malformed_json_is_removed_without_raising(monkeypatch, tmp_path):
    config = configure_dependencies(cache_dir=str(tmp_path / "cache"))
    path = Path(deps_runtime._manifest_index_path(config, "mymod==1.0.0", "requirements", None))
    path.parent.mkdir(parents=True)
    cases = [
        "{not json",
        "[" * 5000 + "]" * 5000,
        json.dumps({"format": 1, "created": 10**400, "last_used": 1.0}),
        json.dumps({"format": 1, "created": 1.0, "last_used": 10**400}),
        json.dumps(
            {
                "format": 1,
                "created": 1.0,
                "last_used": 2.0,
                "python": "3.12.3",
                "implementation": "cpython",
                "platform": "linux_x86_64",
                "requirements": [],
                "wheels": [
                    {
                        "name": "pkg",
                        "version": "1",
                        "filename": "pkg-1-py3-none-any.whl",
                        "size": 2**54,
                    }
                ],
            }
        ),
    ]
    for text in cases:
        path.write_text(text, encoding="utf-8")
        assert deps_runtime._load_manifest_index(config, str(path)) is None
        assert not path.exists()
    path.write_text('{"format": 1}', encoding="utf-8")
    monkeypatch.setattr(deps_runtime, "_MAX_INDEX_BYTES", 8)
    assert deps_runtime._load_manifest_index(config, str(path)) is None
    assert not path.exists()


def test_manifest_index_write_rejects_oversized_payload(monkeypatch, tmp_path):
    config = configure_dependencies(cache_dir=str(tmp_path / "cache"))
    resolved = ResolvedSet(
        python=platform.python_version(),
        implementation=sys.implementation.name.lower(),
        platform=sysconfig.get_platform().replace("-", "_").lower(),
    )
    path = Path(deps_runtime._manifest_index_path(config, "mymod==1.0.0", "requirements", None))
    monkeypatch.setattr(deps_runtime, "_MAX_INDEX_BYTES", 16)
    with pytest.raises(DependencyError) as excinfo:
        deps_runtime._write_manifest_index(config, str(path), resolved)
    assert excinfo.value.reason == "manifest-index-too-large"
    assert not path.exists()


def test_offline_wheelhouse_miss_maps_to_offline_miss(monkeypatch, tmp_path):
    wheelhouse = tmp_path / "wheels"
    wheelhouse.mkdir()
    cache = tmp_path / "cache"
    configure_dependencies(cache_dir=str(cache), offline=True, wheelhouse=str(wheelhouse))
    monkeypatch.setattr(
        deps_manifest,
        "_make_index",
        lambda index_url: pytest.fail("offline mode must not build a network index"),
    )
    runtime = SubprocessRuntime(NullValidator("python"))
    with pytest.raises(OfflineMiss) as excinfo:
        runtime.execute("print(1)\n", dependencies="ghost==1.0.0")
    assert isinstance(excinfo.value.__cause__, ResolutionError)
    with pytest.raises(OfflineMiss) as desc_exc:
        describe_environment("ghost==1.0.0")
    assert isinstance(desc_exc.value.__cause__, ResolutionError)
    assert list((cache / "envs").iterdir()) == []


def test_describe_validates_max_chars_before_resolution(monkeypatch, tmp_path):
    configure_dependencies(cache_dir=str(tmp_path / "cache"))
    monkeypatch.setattr(
        deps_runtime, "_resolve", lambda *args, **kwargs: pytest.fail("must not resolve")
    )
    for bad in (10, True, "100", None, 63):
        with pytest.raises(ValueError, match="max_chars"):
            describe_for_tool_description("mymod==1.0.0", max_chars=bad)


class _FakeLease:
    def __init__(self) -> None:
        self.released = False

    def release(self) -> None:
        self.released = True


class _FakeCache:
    def __init__(self) -> None:
        self.leases: list[_FakeLease] = []

    def lease_for(self, resolved: ResolvedSet) -> _FakeLease:
        lease = _FakeLease()
        self.leases.append(lease)
        return lease


def test_online_rewrite_preserves_manifest_index_created(monkeypatch, tmp_path):
    config = configure_dependencies(cache_dir=str(tmp_path / "cache"))
    resolved = ResolvedSet(
        python=platform.python_version(),
        implementation=sys.implementation.name.lower(),
        platform=sysconfig.get_platform().replace("-", "_").lower(),
    )
    fake_cache = _FakeCache()
    monkeypatch.setattr(deps_runtime, "_resolve", lambda *args, **kwargs: resolved)
    monkeypatch.setattr(deps_runtime, "_environment_cache", lambda cfg: fake_cache)
    monkeypatch.setattr(deps_runtime, "_verify_runtime_integrity", lambda: None)
    now = [1_700_000_000.0]
    monkeypatch.setattr(deps_runtime, "time", types.SimpleNamespace(time=lambda: now[0]))
    path = Path(deps_runtime._manifest_index_path(config, "mymod==1.0.0", "requirements", None))
    first_lease = deps_runtime.lease_dependency_environment("mymod==1.0.0")
    first_lease.release()
    first = json.loads(path.read_text(encoding="utf-8"))
    assert first["created"] == now[0]
    now[0] += 120.0
    second_lease = deps_runtime.lease_dependency_environment("mymod==1.0.0")
    second_lease.release()
    second = json.loads(path.read_text(encoding="utf-8"))
    assert second["created"] == first["created"]
    assert second["last_used"] == now[0]
    assert all(lease.released for lease in fake_cache.leases)


def test_manifest_index_ttl_expiry_and_cleanup(tmp_path):
    config = configure_dependencies(
        cache_dir=str(tmp_path / "cache"), entry_idle_ttl=10.0, cache_ttl=100.0
    )
    resolved = ResolvedSet(
        python=platform.python_version(),
        implementation=sys.implementation.name.lower(),
        platform=sysconfig.get_platform().replace("-", "_").lower(),
    )
    path = Path(deps_runtime._manifest_index_path(config, "mymod==1.0.0", "requirements", None))
    deps_runtime._write_manifest_index(config, str(path), resolved, created=1000.0, now=1000.0)
    assert deps_runtime._load_manifest_index(config, str(path), now=1005.0) is not None
    assert deps_runtime._load_manifest_index(config, str(path), now=1011.0) is None
    assert not path.exists()
    deps_runtime._write_manifest_index(config, str(path), resolved, created=1000.0, now=1000.0)
    assert deps_runtime._load_manifest_index(config, str(path), now=1101.0) is None
    assert not path.exists()


def test_unverifiable_warning_is_emitted_once_per_process(monkeypatch):
    monkeypatch.setattr(deps_runtime, "verify_codecell_files", lambda **kwargs: UNVERIFIABLE)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        deps_runtime._verify_runtime_integrity()
    assert len(caught) == 1
    assert issubclass(caught[0].category, RuntimeWarning)
    with warnings.catch_warnings(record=True) as second:
        warnings.simplefilter("always")
        deps_runtime._verify_runtime_integrity()
    assert second == []


class _FakeResponse:
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = list(chunks)

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *args: object) -> bool:
        return False

    def read(self, size: int) -> bytes:
        return self._chunks.pop(0) if self._chunks else b""


class _FakeOpener:
    def __init__(self, response: object = None, error: BaseException | None = None) -> None:
        self._response = response
        self._error = error

    def open(self, request: object, timeout: float | None = None) -> object:
        if self._error is not None:
            raise self._error
        return self._response


def _wheel_source_wheel(data: bytes, *, sha256: str | None = None) -> ResolvedWheel:
    return ResolvedWheel(
        name="pkg",
        version="1.0",
        filename="pkg-1.0-py3-none-any.whl",
        sha256=hashlib.sha256(data).hexdigest() if sha256 is None else sha256,
        url="https://example.com/pkg-1.0-py3-none-any.whl",
    )


def test_network_wheel_source_downloads_verifies_and_cleans_up(monkeypatch, tmp_path):
    data = b"wheel-bytes-here"
    wheel = _wheel_source_wheel(data)
    response = _FakeResponse([data[:5], data[5:], b""])
    monkeypatch.setattr(
        deps_env.urllib.request,
        "build_opener",
        lambda *args, **kwargs: _FakeOpener(response=response),
    )
    destination = tmp_path / "downloads"
    fetched = NetworkWheelSource().fetch(wheel, str(destination))
    assert Path(fetched).read_bytes() == data
    assert list(destination.iterdir()) == [destination / wheel.filename]

    bad = _wheel_source_wheel(data, sha256="0" * 64)
    monkeypatch.setattr(
        deps_env.urllib.request,
        "build_opener",
        lambda *args, **kwargs: _FakeOpener(response=_FakeResponse([data, b""])),
    )
    bad_destination = tmp_path / "bad-downloads"
    with pytest.raises(DependencyError) as excinfo:
        NetworkWheelSource().fetch(bad, str(bad_destination))
    assert excinfo.value.reason == "wheel-hash-mismatch"
    assert list(bad_destination.iterdir()) == []

    limit_destination = tmp_path / "limit-downloads"
    monkeypatch.setattr(
        deps_env.urllib.request,
        "build_opener",
        lambda *args, **kwargs: _FakeOpener(response=_FakeResponse([data, b""])),
    )
    with pytest.raises(BudgetExceeded) as excinfo_budget:
        NetworkWheelSource().fetch(wheel, str(limit_destination), max_bytes=len(data) - 1)
    assert excinfo_budget.value.reason == "download-size"
    assert list(limit_destination.iterdir()) == []


@pytest.mark.parametrize(
    "error",
    [http.client.IncompleteRead(b"partial"), http.client.BadStatusLine("garbage")],
)
def test_network_wheel_source_maps_http_exceptions(monkeypatch, tmp_path, error):
    data = b"wheel-bytes"
    wheel = _wheel_source_wheel(data)
    monkeypatch.setattr(
        deps_env.urllib.request,
        "build_opener",
        lambda *args, **kwargs: _FakeOpener(error=error),
    )
    destination = tmp_path / "downloads"
    with pytest.raises(DependencyError) as excinfo:
        NetworkWheelSource().fetch(wheel, str(destination))
    assert excinfo.value.reason == "wheel-fetch-failed"
    assert list(destination.iterdir()) == []


class _BadShapeValidator(NullValidator):
    def __init__(self, command: list[str]) -> None:
        super().__init__("python")
        self._command = command

    @property
    def interpreter(self) -> list[str]:
        return list(self._command)


def test_dependency_validator_argv_shape_is_validated_before_provisioning(monkeypatch, tmp_path):
    configure_dependencies(cache_dir=str(tmp_path / "cache"))
    monkeypatch.setattr(
        runtime_module, "lease_dependency_environment", lambda *a, **k: pytest.fail("no lease")
    )
    for command in ([sys.executable], [sys.executable, "-m", "pip"], []):
        validator = _BadShapeValidator(command)
        for runtime_cls in (SubprocessRuntime, IpcSubprocessRuntime):
            runtime = runtime_cls(validator)
            with pytest.raises(ValueError, match="-c"):
                runtime.execute("print(1)\n", dependencies="mymod==1.0.0")


def test_dependency_validator_flags_are_preserved() -> None:
    class _FlagsValidator(_BadShapeValidator):
        pass

    validator = _FlagsValidator([sys.executable, "-u", "-I", "-c"])
    argv = runtime_module._dependency_interpreter_argv(validator, "/venv/python", "print(1)")
    assert argv == ["/venv/python", "-u", "-I", "-c", "print(1)"]


@pytest.mark.parametrize("runtime_cls", [SubprocessRuntime, IpcSubprocessRuntime])
def test_whitespace_or_comment_only_manifest_keeps_host_interpreter(
    monkeypatch, tmp_path, runtime_cls
):
    configure_dependencies(cache_dir=str(tmp_path))
    monkeypatch.setattr(
        runtime_module, "lease_dependency_environment", lambda *a, **k: pytest.fail("no lease")
    )
    manifest = "   \n# only a comment\n\n"
    result = runtime_cls(NullValidator("python")).execute(
        "print('host')\n", timeout=30, dependencies=manifest
    )
    assert result.return_code == 0, result.stderr
    assert result.stdout.strip() == "host"


@requires_provision
def test_pyproject_extra_end_to_end(monkeypatch, tmp_path):
    wheelhouse = tmp_path / "wheels"
    cache = tmp_path / "cache"
    _make_wheel(wheelhouse)
    _configure_online(monkeypatch, wheelhouse=wheelhouse, cache=cache)
    manifest = (
        '[project]\nname = "demo"\nversion = "0.1"\ndependencies = []\n'
        '[project.optional-dependencies]\ndev = ["mymod==1.0.0"]\n'
    )
    runtime = SubprocessRuntime(NullValidator("python"))
    result = runtime.execute(
        "import mymod\nprint(mymod.X)\n",
        timeout=60,
        dependencies=manifest,
        dependencies_kind="pyproject",
        dependencies_extra="dev",
    )
    assert result.return_code == 0, result.stderr
    assert result.stdout.strip() == "42"


@requires_provision
def test_offline_wheelhouse_execute(monkeypatch, tmp_path):
    wheelhouse = tmp_path / "wheels"
    cache = tmp_path / "cache"
    _make_wheel(wheelhouse)
    configure_dependencies(cache_dir=str(cache), offline=True, wheelhouse=str(wheelhouse))
    monkeypatch.setattr(
        deps_manifest,
        "_make_index",
        lambda index_url: pytest.fail("offline wheelhouse must not use the network index"),
    )
    runtime = SubprocessRuntime(NullValidator("python"))
    result = runtime.execute(
        "import mymod\nprint(mymod.X)\n",
        timeout=60,
        dependencies="mymod==1.0.0",
    )
    assert result.return_code == 0, result.stderr
    assert result.stdout.strip() == "42"


def test_describe_offline_uses_wheelhouse_without_network(monkeypatch, tmp_path):
    wheelhouse = tmp_path / "wheels"
    cache = tmp_path / "cache"
    _make_wheel(wheelhouse)
    configure_dependencies(cache_dir=str(cache), offline=True, wheelhouse=str(wheelhouse))
    monkeypatch.setattr(
        deps_manifest,
        "_make_index",
        lambda index_url: pytest.fail("offline description must not build a network index"),
    )
    text = describe_environment("mymod==1.0.0")
    assert "mymod==1.0.0" in text
    assert not (cache / "envs").exists()


@requires_provision
def test_lease_marker_is_held_during_ipc_tool_callback(monkeypatch, tmp_path):
    wheelhouse = tmp_path / "wheels"
    cache = tmp_path / "cache"
    _make_wheel(wheelhouse)
    _configure_online(monkeypatch, wheelhouse=wheelhouse, cache=cache)
    observed: list[int] = []

    def check() -> int:
        observed.append(len(_lease_markers(cache)))
        return 7

    runtime = IpcSubprocessRuntime(NullValidator("python"))
    result = runtime.execute(
        "print(check())\n",
        namespace={"check": check},
        timeout=60,
        dependencies="mymod==1.0.0",
    )
    assert result.return_code == 0, result.stderr
    assert result.stdout.strip() == "7"
    assert observed == [1]
    assert _lease_markers(cache) == []


def test_concurrent_configure_dependencies_seals_one_winner(tmp_path):
    barrier = threading.Barrier(4)
    winners: list[object] = []
    errors: list[BaseException] = []
    lock = threading.Lock()

    def worker() -> None:
        barrier.wait()
        try:
            config = configure_dependencies(cache_dir=str(tmp_path / "cache"))
            with lock:
                winners.append(config)
        except BaseException as exc:  # noqa: BLE001 - surfaced in assertions
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert all(not thread.is_alive() for thread in threads)
    assert len(winners) == 1
    assert len(errors) == 3
    assert all(isinstance(exc, ConfigurationSealedError) for exc in errors)


def test_launcher_loads_codecell_by_spec_without_inserting_package_root(monkeypatch, tmp_path):
    fake_root = tmp_path / "site-packages"
    pkg = fake_root / "codecell"
    (pkg / "ipc").mkdir(parents=True)
    (pkg / "runtime").mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "ipc" / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "runtime" / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "runtime" / "_runtime.py").write_text("", encoding="utf-8")
    (pkg / "ipc" / "_probe.py").write_text(
        "def main():\n"
        "    import json, sys\n"
        "    print(json.dumps({\"package\": __import__('codecell').__file__,"
        ' "path_ok": all(p != ' + repr(str(fake_root)) + " for p in sys.path)}))\n",
        encoding="utf-8",
    )
    (fake_root / "json.py").write_text(
        "raise RuntimeError('host site-packages shadow imported')\n", encoding="utf-8"
    )
    monkeypatch.setattr(ipc_bootstrap, "__file__", str(pkg / "ipc" / "_ipc_bootstrap.py"))
    command = ipc_bootstrap._launcher_command("ipc._probe", forward_path=False)
    script = command[2]
    assert "sys.path.insert(0" not in script
    assert "spec_from_file_location" in script
    work = tmp_path / "work"
    work.mkdir()
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=work,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["package"] == str(pkg / "__init__.py")
    assert payload["path_ok"] is True
