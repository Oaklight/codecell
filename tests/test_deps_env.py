"""Tests for disposable dependency environments, TTL cache and offline mode (#45)."""

from __future__ import annotations

import base64
import contextlib
import csv
import hashlib
import importlib.util
import io
import json
import os
import platform as platform_mod
import shutil
import socket
import stat
import subprocess
import sys
import sysconfig
import threading
import time
import types
import urllib.request
import warnings
import zipfile
from pathlib import Path

import pytest

import codecell.deps._deps_env as deps_env
from codecell.deps._deps_env import (
    _CACHE_KEY_HEX,
    EnvironmentCache,
    _cache_key,
    _cache_key_hash,
    _CacheLock,
    _key_inputs,
    _read_manifest,
    _remove_entry,
    _runtime_key_inputs,
    _validate_wheelhouse,
    _write_manifest,
    _zip_member_parts,
    default_cache_root,
)
from codecell.deps._deps_integrity import read_entry_manifest, write_entry_manifest
from codecell.deps._deps_types import (
    BudgetExceeded,
    Budgets,
    DependencyError,
    DepsConfig,
    IntegrityError,
    OfflineMiss,
    ResolvedSet,
    ResolvedWheel,
)


class FakeClock:
    def __init__(self, now: float = 1_700_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _ensurepip_available() -> bool:
    try:
        return (
            importlib.util.find_spec("ensurepip") is not None
            and importlib.util.find_spec("ensurepip._bundled") is not None
        )
    except (ImportError, ValueError):
        return False


requires_ensurepip = pytest.mark.skipif(
    not _ensurepip_available(), reason="ensurepip is unavailable"
)

_ENSUREPIP_TESTS = frozenset(
    {
        "test_cache_miss_then_hit_updates_last_used_and_manifest",
        "test_installed_interpreter_imports_module_from_wheel",
        "test_provisioning_leaves_host_environment_untouched",
        "test_offline_hit_uses_cache_without_wheelhouse",
        "test_budget_timeout_with_slow_installer",
        "test_unzip_fallback_when_pip_is_absent",
        "test_ttl_entry_idle_expiry",
        "test_ttl_total_cache_expiry_even_when_recently_used",
        "test_ttl_intersection_between_two_clocks",
        "test_sweep_is_throttled_and_force_overrides",
        "test_constructor_sweeps_expired_entries",
        "test_size_cap_evicts_oldest_first",
        "test_busy_entry_is_not_deleted",
        "test_concurrent_provisioning_builds_once",
        "test_lease_blocks_sweep_and_hit_path_rebuild_until_released",
        "test_lease_blocks_size_cap_eviction",
        "test_lease_heartbeat_touches_marker_and_thread_stops_on_release",
        "test_stale_lease_is_ignored_by_sweep",
        "test_stale_lease_without_local_pid_is_ignored",
        "test_build_uses_final_path_for_console_script_unzip",
        "test_build_uses_final_path_for_console_script_pip",
        "test_building_marker_is_ignored_then_removed_as_orphan",
        "test_build_cleanup_on_keyboard_interrupt",
        "test_tampered_cache_entry_is_rebuilt",
        "test_integrity_failure_after_rebuild_raises",
    }
)


@pytest.fixture(autouse=True)
def _skip_build_tests_without_ensurepip(request: pytest.FixtureRequest) -> None:
    if request.node.name in _ENSUREPIP_TESTS and not _ensurepip_available():
        pytest.skip("ensurepip is unavailable")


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
    (wheelhouse / filename).write_bytes(raw)
    return ResolvedWheel(
        name=name,
        version=version,
        filename=filename,
        sha256=hashlib.sha256(raw).hexdigest(),
        size=len(raw),
    )


def _resolved(
    *wheels: ResolvedWheel,
    python: str | None = None,
    implementation: str | None = None,
    platform: str | None = None,
) -> ResolvedSet:
    return ResolvedSet(
        python=platform_mod.python_version() if python is None else python,
        implementation=sys.implementation.name if implementation is None else implementation,
        platform=(sysconfig.get_platform().replace("-", "_") if platform is None else platform),
        wheels=tuple(wheels),
    )


def _config(cache_dir: Path, **kwargs: object) -> DepsConfig:
    return DepsConfig(cache_dir=str(cache_dir), **kwargs)


def _tree_size(root: Path) -> int:
    total = 0
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            with contextlib.suppress(OSError):
                total += os.lstat(os.path.join(dirpath, name)).st_size
    return total


def test_default_cache_root_per_os() -> None:
    assert default_cache_root("linux", {"HOME": "/home/me"}) == "/home/me/.cache/codecell"
    assert (
        default_cache_root("linux", {"HOME": "/home/me", "XDG_CACHE_HOME": "/xdg"})
        == "/xdg/codecell"
    )
    assert (
        default_cache_root("darwin", {"HOME": "/Users/me"}) == "/Users/me/Library/Caches/codecell"
    )
    assert (
        default_cache_root(
            "win32",
            {"LOCALAPPDATA": r"C:\Users\me\AppData\Local", "USERPROFILE": r"C:\Users\me"},
        )
        == r"C:\Users\me\AppData\Local\codecell\Cache"
    )


def test_config_is_frozen_and_override_wins(tmp_path: Path) -> None:
    config = _config(tmp_path / "override")
    cache = EnvironmentCache(config, time_fn=FakeClock())
    assert cache.cache_root == str(tmp_path / "override")
    assert cache.config is config
    assert cache._config is config
    with pytest.raises(AttributeError):
        cache.config = _config(tmp_path / "other")
    with pytest.raises(AttributeError):
        cache._config = _config(tmp_path / "other")


@requires_ensurepip
def test_cache_miss_then_hit_updates_last_used_and_manifest(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)
    clock = FakeClock()
    cache = EnvironmentCache(
        _config(tmp_path / "cache", wheelhouse=str(wheelhouse)), time_fn=clock
    )
    resolved = _resolved(wheel)
    interpreter = cache.interpreter_for(resolved)
    assert os.path.isfile(interpreter)
    envs = Path(cache.cache_root) / "envs"
    entries = list(envs.iterdir())
    assert len(entries) == 1
    entry = entries[0]
    manifest_path = entry / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["format"] == 1
    assert manifest["version"] == 1
    expected_inputs = _key_inputs(resolved)
    runtime = _runtime_key_inputs()
    for field in (
        "format_version",
        "implementation",
        "python",
        "platform",
        "abi",
        "libc",
        "pip_version",
    ):
        assert expected_inputs[field] == runtime[field]
    expected_wheel_digests = hashlib.sha256(
        f"mymod==1.0.0|{wheel.filename}|{wheel.sha256}\n".encode()
    ).hexdigest()
    assert expected_inputs["wheel_digests"] == expected_wheel_digests
    assert manifest["key_inputs"] == expected_inputs
    assert manifest["key"] == _cache_key_hash(expected_inputs)
    assert len(entry.name) == _CACHE_KEY_HEX
    assert entry.name == _cache_key(expected_inputs)
    assert manifest["key"].startswith(entry.name)
    assert manifest["created"] == clock.now
    assert manifest["last_used"] == clock.now
    paths = [record["path"] for record in manifest["files"]]
    assert paths == sorted(paths)
    assert "manifest.json" not in paths
    assert "building" not in paths
    module_record = next(
        record for record in manifest["files"] if record["path"].endswith("site-packages/mymod.py")
    )
    assert set(module_record) == {"path", "sha256", "size"}
    assert module_record["sha256"] == hashlib.sha256(b"X = 42\n").hexdigest()
    assert module_record["size"] == len(b"X = 42\n")
    clock.advance(120)
    assert cache.interpreter_for(resolved) == interpreter
    updated = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert updated["created"] == manifest["created"]
    assert updated["last_used"] == clock.now
    assert len(list(envs.iterdir())) == 1


@requires_ensurepip
def test_tampered_cache_entry_is_rebuilt(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)
    clock = FakeClock()
    cache = EnvironmentCache(
        _config(tmp_path / "cache", wheelhouse=str(wheelhouse)), time_fn=clock
    )
    resolved = _resolved(wheel)
    interpreter = cache.interpreter_for(resolved)
    entry = _only_entry(cache)
    module = next(path for path in entry.rglob("mymod.py") if "site-packages" in path.parts)
    module.write_text("TAMPERED = True\n", encoding="utf-8")
    assert cache.interpreter_for(resolved) == interpreter
    assert module.read_text(encoding="utf-8") == "X = 42\n"
    assert len(list((Path(cache.cache_root) / "envs").iterdir())) == 1


@requires_ensurepip
def test_integrity_failure_after_rebuild_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)
    cache = EnvironmentCache(
        _config(tmp_path / "cache", wheelhouse=str(wheelhouse)), time_fn=FakeClock()
    )
    resolved = _resolved(wheel)
    cache.interpreter_for(resolved)
    real_verify = deps_env.verify_cache_entry
    calls = 0

    def flaky_verify(entry_dir: str) -> None:
        nonlocal calls
        calls += 1
        if calls <= 2:
            raise IntegrityError("tampered", reason="mismatch")
        real_verify(entry_dir)

    monkeypatch.setattr(deps_env, "verify_cache_entry", flaky_verify)
    with pytest.raises(DependencyError) as excinfo:
        cache.interpreter_for(resolved)
    assert excinfo.value.reason == "integrity-failed"
    assert calls == 2
    assert list((Path(cache.cache_root) / "envs").iterdir()) == []


@requires_ensurepip
def test_installed_interpreter_imports_module_from_wheel(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)
    cache = EnvironmentCache(
        _config(tmp_path / "cache", wheelhouse=str(wheelhouse)), time_fn=FakeClock()
    )
    interpreter = cache.interpreter_for(_resolved(wheel))
    proc = subprocess.run(
        [interpreter, "-c", "import mymod; print(mymod.X)"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert proc.stdout.strip() == "42"


@requires_ensurepip
def test_provisioning_leaves_host_environment_untouched(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    module = "ccmod_" + os.urandom(4).hex()
    wheel = _make_wheel(wheelhouse, name=module, module=module)
    cache = EnvironmentCache(
        _config(tmp_path / "cache", wheelhouse=str(wheelhouse)), time_fn=FakeClock()
    )
    before_path = list(sys.path)
    interpreter = cache.interpreter_for(_resolved(wheel))
    assert os.path.commonpath([cache.cache_root, os.path.abspath(interpreter)]) == (
        cache.cache_root
    )
    assert sys.path == before_path
    assert module not in sys.modules
    probe = subprocess.run(
        [
            sys.executable,
            "-c",
            f"import importlib.util; print(importlib.util.find_spec({module!r}) is None)",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert probe.stdout.strip() == "True"


def test_offline_miss_no_wheelhouse_makes_no_network_attempt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _boom(*args: object, **kwargs: object) -> None:
        raise AssertionError("network attempt in offline mode")

    monkeypatch.setattr(socket, "socket", _boom)
    monkeypatch.setattr(urllib.request, "urlopen", _boom)
    wheel = _make_wheel(tmp_path / "wheels")
    cache = EnvironmentCache(_config(tmp_path / "cache", offline=True), time_fn=FakeClock())
    with pytest.raises(OfflineMiss):
        cache.interpreter_for(_resolved(wheel))
    assert list((Path(cache.cache_root) / "envs").iterdir()) == []


def test_offline_miss_wheel_not_in_wheelhouse(tmp_path: Path) -> None:
    wheel = _make_wheel(tmp_path / "source")
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    cache = EnvironmentCache(
        _config(tmp_path / "cache", offline=True, wheelhouse=str(wheelhouse)),
        time_fn=FakeClock(),
    )
    with pytest.raises(OfflineMiss):
        cache.interpreter_for(_resolved(wheel))
    assert list((Path(cache.cache_root) / "envs").iterdir()) == []
    assert list((Path(cache.cache_root) / "tmp").iterdir()) == []


@requires_ensurepip
def test_offline_hit_uses_cache_without_wheelhouse(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)
    clock = FakeClock()
    cache_root = tmp_path / "cache"
    resolved = _resolved(wheel)
    online = EnvironmentCache(_config(cache_root, wheelhouse=str(wheelhouse)), time_fn=clock)
    interpreter = online.interpreter_for(resolved)
    offline = EnvironmentCache(_config(cache_root, offline=True), time_fn=clock)
    assert offline.interpreter_for(resolved) == interpreter


def test_atomic_failure_leaves_no_partial_entry(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)
    bad_wheel = ResolvedWheel(
        name=wheel.name,
        version=wheel.version,
        filename=wheel.filename,
        sha256="0" * 64,
        size=wheel.size,
    )
    cache = EnvironmentCache(
        _config(tmp_path / "cache", wheelhouse=str(wheelhouse)), time_fn=FakeClock()
    )
    with pytest.raises(DependencyError) as excinfo:
        cache.interpreter_for(_resolved(bad_wheel))
    assert excinfo.value.reason == "wheel-hash-mismatch"
    assert list((Path(cache.cache_root) / "envs").iterdir()) == []
    assert list((Path(cache.cache_root) / "tmp").iterdir()) == []

    other_root = tmp_path / "cache2"
    missing = ResolvedWheel(
        name="second",
        version="1.0.0",
        filename="second-1.0.0-py3-none-any.whl",
        sha256="a" * 64,
        size=0,
    )
    cache2 = EnvironmentCache(_config(other_root, wheelhouse=str(wheelhouse)), time_fn=FakeClock())
    with pytest.raises(DependencyError) as excinfo2:
        cache2.interpreter_for(_resolved(wheel, missing))
    assert excinfo2.value.reason == "wheel-missing"
    assert list((Path(cache2.cache_root) / "envs").iterdir()) == []
    assert list((Path(cache2.cache_root) / "tmp").iterdir()) == []


def test_budget_package_count(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    first = _make_wheel(wheelhouse, name="first")
    second = _make_wheel(wheelhouse, name="second")
    cache = EnvironmentCache(
        _config(tmp_path / "cache", wheelhouse=str(wheelhouse), budgets=Budgets(max_packages=1)),
        time_fn=FakeClock(),
    )
    with pytest.raises(BudgetExceeded):
        cache.interpreter_for(_resolved(first, second))
    assert list((Path(cache.cache_root) / "envs").iterdir()) == []


def test_budget_unpacked_size(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)
    cache = EnvironmentCache(
        _config(
            tmp_path / "cache",
            wheelhouse=str(wheelhouse),
            budgets=Budgets(max_unpacked_bytes=1),
        ),
        time_fn=FakeClock(),
    )
    with pytest.raises(BudgetExceeded):
        cache.interpreter_for(_resolved(wheel))
    assert list((Path(cache.cache_root) / "envs").iterdir()) == []
    assert list((Path(cache.cache_root) / "tmp").iterdir()) == []


def test_budget_timeout_with_slow_installer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Build the venv structure without a subprocess, so the budget expires in
    # the pip-install step this test exercises.  A real `venv` creation under
    # a 50 ms timeout just kills an interpreter mid-write, and Windows can
    # hold the half-created tree for longer than the cleanup retry window.
    monkeypatch.setattr(
        EnvironmentCache,
        "_create_venv",
        lambda self, venv_dir, **kwargs: os.makedirs(venv_dir, exist_ok=True),
    )
    monkeypatch.setattr(
        EnvironmentCache, "_venv_has_pip", lambda self, interpreter, **kwargs: True
    )

    def slow_runner(
        argv: list[str],
        *,
        timeout: float = 0.0,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        if "pip" in argv and "install" in argv:
            time.sleep(0.15)
            raise subprocess.TimeoutExpired(argv, timeout)
        return subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=env,
            cwd=cwd,
        )

    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)
    cache = EnvironmentCache(
        _config(
            tmp_path / "cache",
            wheelhouse=str(wheelhouse),
            budgets=Budgets(install_timeout=0.05),
        ),
        time_fn=FakeClock(),
        command_runner=slow_runner,
    )
    with pytest.raises(BudgetExceeded):
        cache.interpreter_for(_resolved(wheel))
    assert list((Path(cache.cache_root) / "envs").iterdir()) == []
    assert list((Path(cache.cache_root) / "tmp").iterdir()) == []


@requires_ensurepip
def test_unzip_fallback_when_pip_is_absent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        EnvironmentCache, "_venv_has_pip", lambda self, interpreter, **kwargs: False
    )
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)
    cache = EnvironmentCache(
        _config(tmp_path / "cache", wheelhouse=str(wheelhouse)), time_fn=FakeClock()
    )
    interpreter = cache.interpreter_for(_resolved(wheel))
    proc = subprocess.run(
        [interpreter, "-c", "import mymod; print(mymod.X)"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert proc.stdout.strip() == "42"


@requires_ensurepip
def test_ttl_entry_idle_expiry(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)
    clock = FakeClock()
    cache = EnvironmentCache(
        _config(tmp_path / "cache", wheelhouse=str(wheelhouse)), time_fn=clock
    )
    interpreter = cache.interpreter_for(_resolved(wheel))
    clock.advance(23 * 3600)
    assert cache.sweep(force=True) == 0
    assert os.path.isfile(interpreter)
    clock.advance(2 * 3600)
    assert cache.sweep(force=True) == 1
    assert not os.path.exists(interpreter)


def test_ttl_total_cache_expiry_even_when_recently_used(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)
    clock = FakeClock()
    resolved = _resolved(wheel)
    cache = EnvironmentCache(
        _config(
            tmp_path / "cache",
            wheelhouse=str(wheelhouse),
            entry_idle_ttl=10 * 24 * 3600,
            cache_ttl=7 * 24 * 3600,
        ),
        time_fn=clock,
    )
    interpreter = cache.interpreter_for(resolved)
    clock.advance(6 * 24 * 3600)
    assert cache.interpreter_for(resolved) == interpreter
    clock.advance(23 * 3600)
    assert cache.sweep(force=True) == 0
    assert os.path.isfile(interpreter)
    clock.advance(2 * 3600)
    assert cache.sweep(force=True) == 1
    assert not os.path.exists(interpreter)


def test_ttl_intersection_between_two_clocks(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel_a = _make_wheel(wheelhouse, name="mymod", version="1.0.0")
    clock = FakeClock()
    cache = EnvironmentCache(
        _config(tmp_path / "cache", wheelhouse=str(wheelhouse)), time_fn=clock
    )
    envs = Path(cache.cache_root) / "envs"
    cache.interpreter_for(_resolved(wheel_a))
    key_a = os.listdir(envs)[0]
    clock.advance(12 * 3600)
    wheel_b = _make_wheel(wheelhouse, name="mymod", version="2.0.0")
    cache.interpreter_for(_resolved(wheel_b))
    key_b = (set(os.listdir(envs)) - {key_a}).pop()
    clock.advance(14 * 3600)
    assert cache.sweep(force=True) == 1
    assert not (envs / key_a).exists()
    assert (envs / key_b).exists()


def test_sweep_is_throttled_and_force_overrides(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)
    clock = FakeClock()
    cache = EnvironmentCache(
        _config(
            tmp_path / "cache",
            wheelhouse=str(wheelhouse),
            entry_idle_ttl=3600,
            sweep_interval=100 * 3600,
        ),
        time_fn=clock,
    )
    interpreter = cache.interpreter_for(_resolved(wheel))
    clock.advance(2 * 3600)
    assert cache.sweep() == 0
    assert os.path.isfile(interpreter)
    assert cache.sweep(force=True) == 1
    assert not os.path.exists(interpreter)


def test_constructor_sweeps_expired_entries(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)
    clock = FakeClock()
    cache_root = tmp_path / "cache"
    first = EnvironmentCache(_config(cache_root, wheelhouse=str(wheelhouse)), time_fn=clock)
    first.interpreter_for(_resolved(wheel))
    envs = Path(first.cache_root) / "envs"
    assert len(list(envs.iterdir())) == 1
    clock.advance(8 * 24 * 3600)
    second = EnvironmentCache(_config(cache_root, wheelhouse=str(wheelhouse)), time_fn=clock)
    assert list((Path(second.cache_root) / "envs").iterdir()) == []


def test_size_cap_evicts_oldest_first(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel_a = _make_wheel(wheelhouse, name="mymod", version="1.0.0")
    wheel_b = _make_wheel(wheelhouse, name="mymod", version="2.0.0")
    clock = FakeClock()
    cache_root = tmp_path / "cache"
    cache = EnvironmentCache(_config(cache_root, wheelhouse=str(wheelhouse)), time_fn=clock)
    envs = Path(cache.cache_root) / "envs"
    cache.interpreter_for(_resolved(wheel_a))
    key_a = os.listdir(envs)[0]
    clock.advance(60)
    cache.interpreter_for(_resolved(wheel_b))
    key_b = (set(os.listdir(envs)) - {key_a}).pop()
    size_a = _tree_size(envs / key_a)
    size_b = _tree_size(envs / key_b)
    assert size_a > 1
    assert size_b > 1
    total = size_a + size_b
    clock.advance(3600)
    EnvironmentCache(
        _config(cache_root, wheelhouse=str(wheelhouse), cache_max_bytes=total - 1),
        time_fn=clock,
    )
    assert not (envs / key_a).exists()
    assert (envs / key_b).exists()


def test_busy_entry_is_not_deleted(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)
    clock = FakeClock()
    cache = EnvironmentCache(
        _config(tmp_path / "cache", wheelhouse=str(wheelhouse)), time_fn=clock
    )
    cache.interpreter_for(_resolved(wheel))
    envs = Path(cache.cache_root) / "envs"
    key = os.listdir(envs)[0]
    clock.advance(8 * 24 * 3600)
    lock_path = Path(cache.cache_root) / "locks" / f"{key}.lock"
    lock_path.write_text(
        json.dumps(
            {
                "pid": os.getpid(),
                "host": socket.gethostname(),
                "time": clock.now,
                "token": "active",
            }
        ),
        encoding="utf-8",
    )
    assert cache.sweep(force=True) == 0
    assert (envs / key).exists()
    lock_path.unlink()
    assert cache.sweep(force=True) == 1
    assert not (envs / key).exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX owner/mode checks")
def test_permission_refusal_world_writable_root(tmp_path: Path) -> None:
    root = tmp_path / "world"
    root.mkdir()
    root.chmod(0o777)
    with pytest.raises(DependencyError) as excinfo:
        EnvironmentCache(_config(root), time_fn=FakeClock())
    assert excinfo.value.reason == "permissions"

    group = tmp_path / "group"
    group.mkdir()
    group.chmod(0o775)
    with pytest.raises(DependencyError) as excinfo2:
        EnvironmentCache(_config(group), time_fn=FakeClock())
    assert excinfo2.value.reason == "permissions"


def test_concurrent_provisioning_builds_once(tmp_path: Path) -> None:
    class _CountingSource:
        def __init__(self, source_dir: Path) -> None:
            self._source_dir = source_dir
            self._lock = threading.Lock()
            self.calls = 0

        def fetch(
            self,
            wheel: ResolvedWheel,
            dest_dir: str,
            *,
            timeout: float | None = None,
            max_bytes: int | None = None,
        ) -> str:
            with self._lock:
                self.calls += 1
            os.makedirs(dest_dir, exist_ok=True)
            destination = os.path.join(dest_dir, wheel.filename)
            shutil.copyfile(self._source_dir / wheel.filename, destination)
            return destination

    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)
    source = _CountingSource(wheelhouse)
    cache = EnvironmentCache(
        _config(tmp_path / "cache", wheelhouse=str(wheelhouse)),
        time_fn=FakeClock(),
        wheel_source=source,
    )
    resolved = _resolved(wheel)
    barrier = threading.Barrier(2)
    results: list[str | None] = [None, None]
    errors: list[BaseException] = []

    def worker(index: int) -> None:
        barrier.wait()
        try:
            results[index] = cache.interpreter_for(resolved)
        except BaseException as exc:  # noqa: BLE001 - surfaced in the assertion below
            errors.append(exc)

    join_timeout = 300 if os.name == "nt" else 120
    threads = [threading.Thread(target=worker, args=(index,)) for index in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=join_timeout)
    assert all(not thread.is_alive() for thread in threads)
    assert errors == []
    assert results[0] is not None
    assert results[0] == results[1]
    assert source.calls == 1
    assert len(list((Path(cache.cache_root) / "envs").iterdir())) == 1


def _only_entry(cache: EnvironmentCache) -> Path:
    entries = list((Path(cache.cache_root) / "envs").iterdir())
    assert len(entries) == 1
    return entries[0]


def _dead_pid() -> int:
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    proc.wait(timeout=30)
    return proc.pid


def test_lease_blocks_sweep_and_hit_path_rebuild_until_released(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)
    clock = FakeClock()
    cache = EnvironmentCache(
        _config(tmp_path / "cache", wheelhouse=str(wheelhouse)), time_fn=clock
    )
    resolved = _resolved(wheel)
    with cache.lease_for(resolved) as lease:
        interpreter = lease.interpreter
        assert os.path.isfile(interpreter)
        entry = _only_entry(cache)
        assert entry == Path(lease.entry_dir)
        markers = list((entry / "inuse").iterdir())
        assert len(markers) == 1
        assert markers[0].name.startswith(f"{os.getpid()}-")
        clock.advance(8 * 24 * 3600)
        assert cache.sweep(force=True) == 0
        assert entry.exists()
        assert cache.interpreter_for(resolved) == interpreter
        assert entry.exists()
    assert not (entry / "inuse").exists()
    assert cache.sweep(force=True) == 1
    assert not entry.exists()


def test_lease_blocks_size_cap_eviction(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel_a = _make_wheel(wheelhouse, name="mymod", version="1.0.0")
    wheel_b = _make_wheel(wheelhouse, name="mymod", version="2.0.0")
    clock = FakeClock()
    cache_root = tmp_path / "cache"
    cache = EnvironmentCache(
        _config(cache_root, wheelhouse=str(wheelhouse)),
        time_fn=clock,
        lease_heartbeat=0.02,
    )
    with cache.lease_for(_resolved(wheel_a)) as lease:
        entry_a = Path(lease.entry_dir)
        clock.advance(60)
        cache.interpreter_for(_resolved(wheel_b))
        envs = Path(cache.cache_root) / "envs"
        assert entry_a.exists()
        assert len(list(envs.iterdir())) == 2
        clock.advance(4000)
        EnvironmentCache(
            _config(cache_root, wheelhouse=str(wheelhouse), cache_max_bytes=1),
            time_fn=clock,
        )
        assert entry_a.exists()
        assert list(envs.iterdir()) == [entry_a]


def test_lease_heartbeat_touches_marker_and_thread_stops_on_release(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)
    cache = EnvironmentCache(
        _config(tmp_path / "cache", wheelhouse=str(wheelhouse)),
        time_fn=FakeClock(),
        lease_heartbeat=0.01,
    )
    before = {thread.ident for thread in threading.enumerate()}
    lease = cache.lease_for(_resolved(wheel))
    marker = next((Path(lease.entry_dir) / "inuse").iterdir())
    try:
        os.utime(marker, (1.0, 1.0))
        deadline = time.monotonic() + 5.0
        while os.stat(marker).st_mtime <= 1.0 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert os.stat(marker).st_mtime > 1.0
        names = [
            thread.name
            for thread in threading.enumerate()
            if thread.name.startswith("codecell-lease-")
        ]
        assert len(names) == 1
    finally:
        lease.release()
    lease.release()  # idempotent
    assert not marker.exists()
    remaining = [
        thread
        for thread in threading.enumerate()
        if thread.name.startswith("codecell-lease-") and thread.ident not in before
    ]
    assert remaining == []


def test_stale_lease_is_ignored_by_sweep(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)
    clock = FakeClock()
    cache = EnvironmentCache(
        _config(
            tmp_path / "cache",
            wheelhouse=str(wheelhouse),
            entry_idle_ttl=1.0,
        ),
        time_fn=clock,
        lease_stale_seconds=180.0,
    )
    resolved = _resolved(wheel)
    cache.interpreter_for(resolved)
    entry = _only_entry(cache)
    dead = _dead_pid()
    inuse = entry / "inuse"
    inuse.mkdir(mode=0o700)
    marker = inuse / f"{dead}-deadbeef"
    marker.write_text(
        json.dumps(
            {
                "pid": dead,
                "host": socket.gethostname(),
                "token": "deadbeef",
                "created": clock.now,
            }
        ),
        encoding="utf-8",
    )
    os.utime(marker, (clock.now - 10.0, clock.now - 10.0))
    clock.advance(5.0)
    assert cache.sweep(force=True) == 0
    assert entry.exists()
    clock.advance(200.0)
    assert cache.sweep(force=True) == 1
    assert not entry.exists()


def test_stale_lease_without_local_pid_is_ignored(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)
    clock = FakeClock()
    cache = EnvironmentCache(
        _config(tmp_path / "cache", wheelhouse=str(wheelhouse), entry_idle_ttl=1.0),
        time_fn=clock,
        lease_stale_seconds=180.0,
    )
    resolved = _resolved(wheel)
    with cache.lease_for(resolved):
        entry = _only_entry(cache)
        (entry / "inuse").mkdir(exist_ok=True)
        marker = entry / "inuse" / "other-host"
        marker.write_text(
            json.dumps({"pid": os.getpid(), "host": "another-host", "token": "x"}),
            encoding="utf-8",
        )
        clock.advance(5.0)
        assert cache.sweep(force=True) == 0
        os.utime(marker, (clock.now - 200.0, clock.now - 200.0))
        clock.advance(1.0)
    assert cache.sweep(force=True) == 1
    assert not entry.exists()


def _make_raw_wheel(
    wheelhouse: Path,
    members: list[tuple[str, bytes, int | None]],
    *,
    name: str = "rawpkg",
    version: str = "1.0.0",
    root_is_purelib: bool = True,
    wheel_tags: tuple[str, ...] = ("py3-none-any",),
) -> tuple[ResolvedWheel, Path]:
    filename = f"{name}-{version}-py3-none-any.whl"
    all_members = list(members)
    if not any(member.endswith(".dist-info/WHEEL") for member, _data, _mode in all_members):
        wheel_text = (
            "Wheel-Version: 1.0\n"
            "Generator: codecell-tests\n"
            f"Root-Is-Purelib: {'true' if root_is_purelib else 'false'}\n"
            + "".join(f"Tag: {tag}\n" for tag in wheel_tags)
        )
        all_members.append(
            (
                f"{name}-{version}.dist-info/WHEEL",
                wheel_text.encode(),
                None,
            )
        )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for member_name, data, mode in all_members:
            info = zipfile.ZipInfo(member_name)
            # ZipInfo.__init__ rewrites os.sep to "/" on Windows; keep the raw
            # name so unsafe backslash names reach the installer unchanged.
            info.filename = member_name
            info.compress_type = zipfile.ZIP_DEFLATED
            if mode is not None:
                info.external_attr = mode << 16
            archive.writestr(info, data)
    raw = buffer.getvalue()
    wheelhouse.mkdir(parents=True, exist_ok=True)
    path = wheelhouse / filename
    path.write_bytes(raw)
    wheel = ResolvedWheel(
        name=name,
        version=version,
        filename=filename,
        sha256=hashlib.sha256(raw).hexdigest(),
        size=len(raw),
    )
    return wheel, path


def _venv_like(tmp_path: Path) -> tuple[Path, Path, Path]:
    venv = tmp_path / "venv"
    site = venv / "lib" / "python3.12" / "site-packages"
    scripts = venv / "bin"
    site.mkdir(parents=True)
    scripts.mkdir()
    return venv, site, scripts


def _unzip_wheel(
    tmp_path: Path,
    venv: Path,
    site: Path,
    scripts: Path,
    wheel_path: Path,
    *,
    wheelhouse: Path | None = None,
    **kwargs: object,
) -> EnvironmentCache:
    def runner(
        argv: list[str],
        *,
        timeout: float = 0.0,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            argv, 0, stdout=f"{site}\n{site}\n{scripts}\n", stderr=""
        )

    cache = EnvironmentCache(
        _config(tmp_path / "cache", wheelhouse=str(wheelhouse or wheel_path.parent)),
        time_fn=FakeClock(),
        command_runner=runner,
        **kwargs,  # type: ignore[arg-type]
    )
    cache._unzip_install(str(venv), "fake-python", [str(wheel_path)])
    return cache


_UNSAFE_MEMBER_NAMES = [
    "../escape.py",
    "/absolute.py",
    "C:evil.py",
    "C:/evil.py",
    "pkg/../../escape.py",
]
if os.name != "nt":
    # On Windows, zipfile normalises "\" to "/" while reading, so this name
    # never reaches the member-name check.
    _UNSAFE_MEMBER_NAMES.append("dir\\evil.py")


@pytest.mark.parametrize("member_name", _UNSAFE_MEMBER_NAMES)
def test_unzip_rejects_unsafe_member_names(tmp_path: Path, member_name: str) -> None:
    wheelhouse = tmp_path / "wheels"
    venv, site, scripts = _venv_like(tmp_path)
    _, wheel_path = _make_raw_wheel(wheelhouse, [(member_name, b"x", None)])
    with pytest.raises(DependencyError) as excinfo:
        _unzip_wheel(tmp_path, venv, site, scripts, wheel_path, wheelhouse=wheelhouse)
    assert excinfo.value.reason == "unsafe-wheel"
    assert not (tmp_path / "escape.py").exists()
    assert not (site / "escape.py").exists()


def test_zip_member_parts_rejects_nul() -> None:
    with pytest.raises(DependencyError) as excinfo:
        _zip_member_parts("evil\x00.py")
    assert excinfo.value.reason == "unsafe-wheel"


def test_unzip_rejects_symlink_and_fifo_members(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    for index, mode in enumerate((stat.S_IFLNK | 0o777, stat.S_IFIFO | 0o644)):
        venv, site, scripts = _venv_like(tmp_path / f"case{index}")
        _, wheel_path = _make_raw_wheel(
            wheelhouse,
            [("mymod.py", b"target", mode)],
            name=f"rawpkg{index}",
        )
        with pytest.raises(DependencyError) as excinfo:
            _unzip_wheel(tmp_path, venv, site, scripts, wheel_path, wheelhouse=wheelhouse)
        assert excinfo.value.reason == "unsafe-wheel"
        assert not (site / "mymod.py").exists()


def test_unzip_rejects_unknown_data_scheme(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    venv, site, scripts = _venv_like(tmp_path)
    _, wheel_path = _make_raw_wheel(
        wheelhouse,
        [("rawpkg-1.0.0.data/unknown/mymod.py", b"x", None)],
    )
    with pytest.raises(DependencyError) as excinfo:
        _unzip_wheel(tmp_path, venv, site, scripts, wheel_path, wheelhouse=wheelhouse)
    assert excinfo.value.reason == "unsafe-wheel"


def test_unzip_refuses_overwrite_through_symlink(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    host = tmp_path / "host-script"
    host.write_bytes(b"host script\n")
    venv, site, scripts = _venv_like(tmp_path)
    (scripts / "python").symlink_to(host)
    _, wheel_path = _make_raw_wheel(
        wheelhouse,
        [(".data/scripts/python", b"#!python\nprint(1)\n", stat.S_IFREG | 0o755)],
    )
    with pytest.raises(DependencyError) as excinfo:
        _unzip_wheel(tmp_path, venv, site, scripts, wheel_path, wheelhouse=wheelhouse)
    assert excinfo.value.reason == "unsafe-wheel"
    assert host.read_bytes() == b"host script\n"

    host_file = tmp_path / "host-module"
    host_file.write_bytes(b"host module\n")
    site2 = tmp_path / "venv2" / "lib" / "python3.12" / "site-packages"
    scripts2 = tmp_path / "venv2" / "bin"
    site2.mkdir(parents=True)
    scripts2.mkdir()
    (site2 / "mymod.py").symlink_to(host_file)
    _, wheel2 = _make_raw_wheel(
        wheelhouse,
        [("mymod.py", b"wheel module\n", None)],
        name="rawpkg2",
    )
    with pytest.raises(DependencyError) as excinfo2:
        _unzip_wheel(tmp_path, tmp_path / "venv2", site2, scripts2, wheel2, wheelhouse=wheelhouse)
    assert excinfo2.value.reason == "unsafe-wheel"
    assert host_file.read_bytes() == b"host module\n"


def test_unzip_refuses_pyvenv_cfg_and_interpreter_collisions(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    cases = [
        (".data/data/pyvenv.cfg", "pyvenv.cfg"),
        (".data/data/bin/python3", "python3"),
    ]
    for index, (member_name, leaf) in enumerate(cases):
        venv, site, scripts = _venv_like(tmp_path / f"case{index}")
        _, wheel_path = _make_raw_wheel(
            wheelhouse,
            [(member_name, b"evil\n", None)],
            name=f"rawpkg{index}",
        )
        with pytest.raises(DependencyError) as excinfo:
            _unzip_wheel(tmp_path, venv, site, scripts, wheel_path, wheelhouse=wheelhouse)
        assert excinfo.value.reason == "unsafe-wheel"
        assert not (venv / leaf).exists()
        assert not (venv / "bin" / leaf).exists()


def test_unzip_member_count_cap(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    venv, site, scripts = _venv_like(tmp_path)
    _, wheel_path = _make_raw_wheel(
        wheelhouse,
        [(f"mod{i}.py", b"x", None) for i in range(3)],
    )
    with pytest.raises(BudgetExceeded) as excinfo:
        _unzip_wheel(
            tmp_path,
            venv,
            site,
            scripts,
            wheel_path,
            wheelhouse=wheelhouse,
            max_zip_members=2,
        )
    assert excinfo.value.reason == "member-count"
    assert not (site / "mod2.py").exists()


def test_unzip_compression_ratio_cap(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    venv, site, scripts = _venv_like(tmp_path)
    _, wheel_path = _make_raw_wheel(
        wheelhouse,
        [("bomb.py", b"\x00" * 200_000, None)],
    )
    with pytest.raises(DependencyError) as excinfo:
        _unzip_wheel(tmp_path, venv, site, scripts, wheel_path, wheelhouse=wheelhouse)
    assert excinfo.value.reason == "compression-ratio"
    assert not (site / "bomb.py").exists()


def _entry_point_wheel(wheelhouse: Path) -> tuple[ResolvedWheel, Path]:
    return _make_raw_wheel(
        wheelhouse,
        [
            ("mymod.py", b"def main():\n    return 0\n", None),
            (
                "rawpkg-1.0.0.dist-info/METADATA",
                b"Metadata-Version: 2.1\nName: rawpkg\nVersion: 1.0.0\n",
                None,
            ),
            (
                "rawpkg-1.0.0.dist-info/WHEEL",
                b"Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
                None,
            ),
            (
                "rawpkg-1.0.0.dist-info/entry_points.txt",
                b"[console_scripts]\nmytool = mymod:main\n",
                None,
            ),
        ],
    )


def test_build_uses_final_path_for_console_script_unzip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        EnvironmentCache, "_venv_has_pip", lambda self, interpreter, **kwargs: False
    )
    wheelhouse = tmp_path / "wheels"
    wheel, _ = _entry_point_wheel(wheelhouse)
    cache = EnvironmentCache(
        _config(tmp_path / "cache", wheelhouse=str(wheelhouse)), time_fn=FakeClock()
    )
    interpreter = cache.interpreter_for(_resolved(wheel))
    entry = Path(interpreter).parents[2]
    assert entry.parent == Path(cache.cache_root) / "envs"
    assert not (entry / "building").exists()
    assert list((Path(cache.cache_root) / "tmp").iterdir()) == []
    script_name = "mytool" if os.name == "posix" else "mytool.py"
    script = Path(interpreter).parent / script_name
    content = script.read_text(encoding="utf-8")
    assert content.splitlines()[0] == f"#!{interpreter}"


def test_build_uses_final_path_for_console_script_pip(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse, name="rawpkg", version="1.0.0")
    calls: list[list[str]] = []

    def runner(
        argv: list[str],
        *,
        timeout: float = 0.0,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        calls.append(list(argv))
        if "pip" in argv and "--version" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout="pip 99.0\n", stderr="")
        if "pip" in argv and "install" in argv:
            script = Path(os.path.dirname(argv[0])) / "mytool"
            script.write_text(f"#!{argv[0]}\nprint('ok')\n", encoding="utf-8")
            script.chmod(0o755)
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=env,
            cwd=cwd,
        )

    cache = EnvironmentCache(
        _config(tmp_path / "cache", wheelhouse=str(wheelhouse)),
        time_fn=FakeClock(),
        command_runner=runner,
    )
    interpreter = cache.interpreter_for(_resolved(wheel))
    entry = Path(interpreter).parents[2]
    assert entry.parent == Path(cache.cache_root) / "envs"
    assert not (entry / "building").exists()
    script = Path(interpreter).parent / "mytool"
    content = script.read_text(encoding="utf-8")
    assert content.splitlines()[0] == f"#!{interpreter}"
    pip_calls = [argv for argv in calls if "pip" in argv and "install" in argv]
    assert len(pip_calls) == 1
    assert pip_calls[0][0] == interpreter
    assert list((Path(cache.cache_root) / "tmp").iterdir()) == []


def test_building_marker_is_ignored_then_removed_as_orphan(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)
    clock = FakeClock()
    cache = EnvironmentCache(
        _config(tmp_path / "cache", wheelhouse=str(wheelhouse)), time_fn=clock
    )
    cache.interpreter_for(_resolved(wheel))
    entry = _only_entry(cache)
    marker = entry / "building"
    marker.write_text(json.dumps({"pid": 123, "time": clock.now}), encoding="utf-8")
    assert _read_manifest(str(entry)) is None
    clock.advance(10)
    assert cache.sweep(force=True) == 0
    assert entry.exists()
    clock.advance(601)
    assert cache.sweep(force=True) == 1
    assert not entry.exists()


def test_build_cleanup_on_keyboard_interrupt(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)

    def runner(
        argv: list[str],
        *,
        timeout: float = 0.0,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        if "pip" in argv and "install" in argv:
            raise KeyboardInterrupt
        return subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=env,
            cwd=cwd,
        )

    cache = EnvironmentCache(
        _config(tmp_path / "cache", wheelhouse=str(wheelhouse)),
        time_fn=FakeClock(),
        command_runner=runner,
    )
    with pytest.raises(KeyboardInterrupt):
        cache.interpreter_for(_resolved(wheel))
    assert list((Path(cache.cache_root) / "envs").iterdir()) == []
    assert list((Path(cache.cache_root) / "tmp").iterdir()) == []


def test_fetch_requires_valid_sha256_digest(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)
    cases = [
        ("", "no_digest"),
        ("A" * 64, "bad_digest"),
        (wheel.sha256[:-1], "bad_digest"),
        (f"sha256:{wheel.sha256}", "bad_digest"),
        ("g" * 64, "bad_digest"),
    ]
    for index, (digest, reason) in enumerate(cases):
        variant = ResolvedWheel(
            name=wheel.name,
            version=wheel.version,
            filename=wheel.filename,
            sha256=digest,
            size=wheel.size,
        )
        cache = EnvironmentCache(
            _config(tmp_path / f"cache{index}", wheelhouse=str(wheelhouse)),
            time_fn=FakeClock(),
        )
        with pytest.raises(DependencyError) as excinfo:
            cache.interpreter_for(_resolved(variant))
        assert excinfo.value.reason == reason
        assert list((Path(cache.cache_root) / "envs").iterdir()) == []


def test_cache_key_inputs_include_wheel_digests() -> None:
    wheel_a = ResolvedWheel(
        name="pkg",
        version="1.0",
        filename="pkg-1.0-py3-none-any.whl",
        sha256="a" * 64,
    )
    wheel_b = ResolvedWheel(
        name="pkg",
        version="1.0",
        filename="pkg-1.0-py3-none-any.whl",
        sha256="b" * 64,
    )
    inputs_a = _key_inputs(_resolved(wheel_a))
    inputs_b = _key_inputs(_resolved(wheel_b))
    assert inputs_a["wheel_digests"] != inputs_b["wheel_digests"]
    assert _cache_key(inputs_a) != _cache_key(inputs_b)


@pytest.mark.skipif(os.name != "posix", reason="POSIX owner/mode checks")
def test_wheelhouse_permission_refusal(tmp_path: Path) -> None:
    cache_root = tmp_path / "cache"
    for index, mode in enumerate((0o777, 0o775)):
        wheelhouse = tmp_path / f"wheels{index}"
        wheelhouse.mkdir()
        wheelhouse.chmod(mode)
        with pytest.raises(DependencyError) as excinfo:
            EnvironmentCache(_config(cache_root, wheelhouse=str(wheelhouse)), time_fn=FakeClock())
        assert excinfo.value.reason == "wheelhouse-permissions"


@pytest.mark.skipif(os.name != "posix", reason="POSIX owner checks")
def test_wheelhouse_owner_refusal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    wheelhouse = tmp_path / "wheels"
    wheelhouse.mkdir()
    wheelhouse.chmod(0o755)
    owner = os.stat(wheelhouse).st_uid
    monkeypatch.setattr(os, "geteuid", lambda: owner + 1)
    with pytest.raises(DependencyError) as excinfo:
        _validate_wheelhouse(str(wheelhouse))
    assert excinfo.value.reason == "wheelhouse-owner"


def _write_manual_entry(
    root: Path,
    resolved: ResolvedSet,
    *,
    created: float,
    last_used: float,
) -> Path:
    inputs = _key_inputs(resolved)
    entry = root / "envs" / _cache_key(inputs)
    entry.mkdir(parents=True, exist_ok=True)
    manifest = write_entry_manifest(
        str(entry),
        key=_cache_key_hash(inputs),
        extra={
            "version": 1,
            "key_inputs": inputs,
            "interpreter": "venv/bin/python",
            "wheels": [],
        },
    )
    manifest["created"] = created
    manifest["last_used"] = last_used
    _write_manifest(str(entry), manifest)
    return entry


def _unzip_paths(
    tmp_path: Path,
    wheel_paths: list[Path],
    *,
    purelib: Path,
    platlib: Path,
    scripts: Path,
    venv: Path | None = None,
) -> EnvironmentCache:
    def runner(
        argv: list[str],
        *,
        timeout: float = 0.0,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            argv, 0, stdout=f"{purelib}\n{platlib}\n{scripts}\n", stderr=""
        )

    cache = EnvironmentCache(
        _config(tmp_path / "cache", wheelhouse=str(wheel_paths[0].parent)),
        time_fn=FakeClock(),
        command_runner=runner,
    )
    cache._unzip_install(
        str(venv or tmp_path / "venv"), "fake-python", [str(p) for p in wheel_paths]
    )
    return cache


def test_key_inputs_require_running_interpreter_and_include_runtime_facts() -> None:
    inputs = _key_inputs(_resolved())
    assert inputs["format_version"] == 2
    expected = _runtime_key_inputs()
    for field in (
        "format_version",
        "implementation",
        "python",
        "platform",
        "abi",
        "libc",
        "pip_version",
    ):
        assert field in inputs
        assert inputs[field] == expected[field]
    assert len(_cache_key(inputs)) == _CACHE_KEY_HEX
    assert len(_cache_key_hash(inputs)) == 64
    assert _cache_key_hash(inputs).startswith(_cache_key(inputs))

    other_implementation = "pypy" if sys.implementation.name != "pypy" else "cpython"
    wrong_cases = [
        _resolved(implementation=other_implementation),
        _resolved(python=f"{sys.version_info.major}.{sys.version_info.minor + 1}.0"),
        _resolved(platform="definitely_other_platform"),
    ]
    for resolved in wrong_cases:
        with pytest.raises(DependencyError) as excinfo:
            _key_inputs(resolved)
        assert excinfo.value.reason == "interpreter-mismatch"


def test_ttl_both_clocks_must_hold(tmp_path: Path) -> None:
    cache = EnvironmentCache(
        _config(tmp_path / "cache", entry_idle_ttl=100.0, cache_ttl=1000.0),
        time_fn=FakeClock(),
    )
    manifest = {"created": 100.0, "last_used": 100.0}
    assert not cache._is_expired(manifest, 150.0)
    assert cache._is_expired(manifest, 250.0)
    total_expired = {"created": 0.0, "last_used": 900.0}
    assert not cache._is_expired(total_expired, 950.0)
    assert cache._is_expired(total_expired, 1001.0)


def test_lock_breaks_stale_and_empty_locks(tmp_path: Path) -> None:
    clock = FakeClock()
    path = tmp_path / "key.lock"
    stale = json.dumps(
        {
            "pid": -1,
            "host": socket.gethostname(),
            "time": clock.now - 700.0,
            "token": "old",
        }
    )
    path.write_text(stale, encoding="utf-8")
    os.utime(path, (clock.now - 700.0, clock.now - 700.0))
    lock = _CacheLock(str(path), time_fn=clock, stale_seconds=600.0)
    assert lock.acquire(0.0)
    assert "old" not in path.read_text(encoding="utf-8")
    lock.release()
    assert not path.exists()

    path.write_text("", encoding="utf-8")
    os.utime(path, (clock.now - 700.0, clock.now - 700.0))
    empty_lock = _CacheLock(str(path), time_fn=clock, stale_seconds=600.0)
    assert empty_lock.acquire(0.0)
    empty_lock.release()
    assert not path.exists()

    path.write_text("", encoding="utf-8")
    os.utime(path, (clock.now, clock.now))
    fresh_empty = _CacheLock(str(path), time_fn=clock, stale_seconds=600.0)
    assert not fresh_empty.acquire(0.0)
    assert path.exists()


def test_lock_does_not_break_live_same_host_pid(tmp_path: Path) -> None:
    clock = FakeClock()
    path = tmp_path / "live.lock"
    path.write_text(
        json.dumps(
            {
                "pid": os.getpid(),
                "host": socket.gethostname(),
                "time": clock.now - 700.0,
                "token": "active",
            }
        ),
        encoding="utf-8",
    )
    os.utime(path, (clock.now - 700.0, clock.now - 700.0))
    lock = _CacheLock(str(path), time_fn=clock, stale_seconds=600.0)
    assert not lock.acquire(0.05)
    assert path.exists()


def test_lock_heartbeat_and_no_time_time(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    clock = FakeClock()
    path = tmp_path / "heartbeat.lock"
    monkeypatch.setattr(
        deps_env,
        "time",
        types.SimpleNamespace(monotonic=time.monotonic, sleep=time.sleep),
    )
    lock = _CacheLock(str(path), time_fn=clock, stale_seconds=0.2)
    assert lock.acquire(0.0)
    try:
        os.utime(path, (1.0, 1.0))
        deadline = time.monotonic() + 3.0
        while os.stat(path).st_mtime <= 1.0 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert os.stat(path).st_mtime > 1.0
    finally:
        lock.release()
    assert not path.exists()


def test_waiter_timeout_exceeds_lock_stale_threshold(tmp_path: Path) -> None:
    cache = EnvironmentCache(
        _config(tmp_path / "cache", budgets=Budgets(install_timeout=1.0)),
        time_fn=FakeClock(),
        lock_stale_seconds=1000.0,
    )
    assert cache._lock_wait_timeout() > 1000.0


def test_sweep_future_last_sweep_and_orphans(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)
    clock = FakeClock()
    cache = EnvironmentCache(
        _config(tmp_path / "cache", wheelhouse=str(wheelhouse)), time_fn=clock
    )
    root = Path(cache.cache_root)
    resolved = _resolved(wheel)
    entry = _write_manual_entry(
        root, resolved, created=clock.now - 100_000.0, last_used=clock.now - 100_000.0
    )
    (root / "last_sweep").write_text(repr(clock.now + 1000.0), encoding="utf-8")
    old = clock.now - 700.0
    key = _cache_key(_key_inputs(resolved))
    orphan = root / "tmp" / f"build-{key}-dead"
    orphan.mkdir()
    (orphan / "file").write_text("x", encoding="utf-8")
    os.utime(orphan, (old, old))
    sweep_tmp = root / ".sweep-orphan.tmp"
    sweep_tmp.write_text("x", encoding="utf-8")
    os.utime(sweep_tmp, (old, old))
    stale_lock = root / "locks" / "stale.lock"
    stale_lock.write_text(
        json.dumps(
            {
                "pid": -1,
                "host": socket.gethostname(),
                "time": old,
                "token": "old",
            }
        ),
        encoding="utf-8",
    )
    os.utime(stale_lock, (old, old))
    removed = cache.sweep()
    assert removed >= 4
    assert not entry.exists()
    assert not orphan.exists()
    assert not sweep_tmp.exists()
    assert not stale_lock.exists()
    assert float((root / "last_sweep").read_text(encoding="utf-8").strip()) == clock.now


def test_sweep_includes_tmp_in_size_accounting(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)
    clock = FakeClock()
    cache = EnvironmentCache(
        _config(tmp_path / "cache", wheelhouse=str(wheelhouse), sweep_interval=0.0),
        time_fn=clock,
    )
    root = Path(cache.cache_root)
    entry = _write_manual_entry(root, _resolved(wheel), created=clock.now, last_used=clock.now)
    (entry / "payload.bin").write_bytes(b"x" * 100)
    big = root / "tmp" / "recent-build"
    big.mkdir()
    (big / "chunk.bin").write_bytes(b"y" * 200)
    entry_size = _tree_size(entry)
    EnvironmentCache(
        _config(
            tmp_path / "cache",
            wheelhouse=str(wheelhouse),
            sweep_interval=0.0,
            cache_max_bytes=entry_size + 50,
        ),
        time_fn=clock,
    )
    assert not entry.exists()
    assert big.exists()


def test_write_timestamp_failure_warns_non_fatal(tmp_path: Path) -> None:
    cache = EnvironmentCache(_config(tmp_path / "cache"), time_fn=FakeClock())
    root = Path(cache.cache_root)
    last_path = root / "last_sweep"
    last_path.unlink()
    last_path.mkdir()
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        assert cache.sweep(force=True) == 0
    assert any(issubclass(item.category, RuntimeWarning) for item in caught)


def test_constructor_maps_raw_oserror(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(_root: str) -> None:
        raise OSError("denied")

    monkeypatch.setattr(deps_env, "_prepare_root", boom)
    with pytest.raises(DependencyError) as excinfo:
        EnvironmentCache(_config(tmp_path / "cache"), time_fn=FakeClock())
    assert excinfo.value.reason == "cache-init-failed"


def test_remove_errors_wrap_and_failed_removal_not_counted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    entry = tmp_path / "dir"
    entry.mkdir()

    def boom(_path: str) -> None:
        raise OSError("busy")

    monkeypatch.setattr(deps_env, "_rmtree", boom)
    with pytest.raises(DependencyError) as excinfo:
        _remove_entry(str(entry))
    assert excinfo.value.reason == "cache-remove-failed"
    assert _remove_entry(str(tmp_path / "missing")) is False

    cache = EnvironmentCache(_config(tmp_path / "cache"), time_fn=FakeClock())
    target = Path(cache.cache_root) / "envs" / "orphan"
    target.mkdir()
    monkeypatch.setattr(deps_env, "_remove_entry", lambda path: False)
    assert cache.sweep(force=True) == 0
    assert target.exists()


def test_write_manifest_replace_error_wraps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    entry = tmp_path / "entry"
    entry.mkdir()

    def boom(_src: str, _dst: str) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(deps_env.os, "replace", boom)
    with pytest.raises(DependencyError) as excinfo:
        _write_manifest(str(entry), {"key": "x"})
    assert excinfo.value.reason == "manifest-write-failed"
    assert list(entry.glob(".manifest-*.tmp")) == []


def test_manifest_rejects_non_finite_timestamps(tmp_path: Path) -> None:
    entry = tmp_path / "entry"
    entry.mkdir()
    base: dict[str, object] = {
        "format": 1,
        "key": "a" * 64,
        "key_inputs": {},
        "created": 1.0,
        "last_used": 2.0,
        "files": [],
    }
    (entry / "manifest.json").write_text(json.dumps(base), encoding="utf-8")
    assert _read_manifest(str(entry)) == base
    for field, value in (("created", float("nan")), ("last_used", float("inf"))):
        data = dict(base)
        data[field] = value
        (entry / "manifest.json").write_text(json.dumps(data), encoding="utf-8")
        assert _read_manifest(str(entry)) is None


@pytest.mark.skipif(os.name != "posix", reason="symlink creation")
def test_manifest_symlink_record_hides_external_target(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.write_text("x", encoding="utf-8")
    (root / "absolute").symlink_to(outside)
    (root / "inside").write_text("y", encoding="utf-8")
    (root / "relative").symlink_to("inside")
    (root / "escaping").symlink_to("../outside")
    write_entry_manifest(str(root))
    manifest = read_entry_manifest(str(root))
    records = {record["path"]: record for record in manifest["files"]}
    assert records["absolute"] == {"path": "absolute", "symlink": "external"}
    assert records["relative"] == {"path": "relative", "symlink": "inside"}
    assert records["escaping"] == {"path": "escaping", "symlink": "external"}
    assert records["inside"] == {
        "path": "inside",
        "sha256": hashlib.sha256(b"y").hexdigest(),
        "size": 1,
    }
    assert str(tmp_path) not in json.dumps(manifest)


def test_fetch_receives_remaining_time_and_bytes_and_enforces_copy_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)
    captured: list[tuple[float | None, int | None]] = []

    class _Source:
        def fetch(
            self,
            w: ResolvedWheel,
            dest_dir: str,
            *,
            timeout: float | None = None,
            max_bytes: int | None = None,
        ) -> str:
            captured.append((timeout, max_bytes))
            destination = os.path.join(dest_dir, w.filename)
            shutil.copyfile(wheelhouse / w.filename, destination)
            return destination

    budget = wheel.size + 10
    cache = EnvironmentCache(
        _config(
            tmp_path / "cache",
            budgets=Budgets(max_download_bytes=budget, install_timeout=5.0),
        ),
        time_fn=FakeClock(),
        wheel_source=_Source(),
    )
    dest = tmp_path / "dest"
    dest.mkdir()
    deadline = time.monotonic() + 0.5
    paths = cache._fetch_wheels(_resolved(wheel), str(dest), deadline=deadline)
    assert len(paths) == 1
    timeout, max_bytes = captured[0]
    assert timeout is not None and 0.0 < timeout <= 0.5
    assert max_bytes == budget

    small = EnvironmentCache(
        _config(
            tmp_path / "cache2",
            wheelhouse=str(wheelhouse),
            budgets=Budgets(max_download_bytes=wheel.size - 1),
        ),
        time_fn=FakeClock(),
    )
    dest2 = tmp_path / "dest2"
    dest2.mkdir()
    with pytest.raises(BudgetExceeded) as excinfo:
        small._fetch_wheels(_resolved(wheel), str(dest2), deadline=time.monotonic() + 5.0)
    assert excinfo.value.reason == "download-size"
    assert list(dest2.iterdir()) == []


def test_offline_ignores_injected_custom_wheel_source(tmp_path: Path) -> None:
    calls: list[str] = []

    class _Source:
        def fetch(
            self,
            wheel: ResolvedWheel,
            dest_dir: str,
            *,
            timeout: float | None = None,
            max_bytes: int | None = None,
        ) -> str:
            calls.append(wheel.filename)
            raise AssertionError("offline mode must not use custom wheel source")

    wheel = _make_wheel(tmp_path / "source")
    cache = EnvironmentCache(
        _config(tmp_path / "cache", offline=True),
        time_fn=FakeClock(),
        wheel_source=_Source(),
    )
    with pytest.raises(OfflineMiss):
        cache.interpreter_for(_resolved(wheel))
    assert calls == []

    wheelhouse = tmp_path / "empty-wheelhouse"
    wheelhouse.mkdir()
    cache2 = EnvironmentCache(
        _config(tmp_path / "cache2", offline=True, wheelhouse=str(wheelhouse)),
        time_fn=FakeClock(),
        wheel_source=_Source(),
    )
    with pytest.raises(OfflineMiss):
        cache2.interpreter_for(_resolved(wheel))
    assert calls == []


def test_build_passes_scrubbed_env_cwd_minus_i_and_total_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)
    records: list[dict[str, object]] = []
    banned = (
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONHOME",
        "VIRTUAL_ENV",
        "PIP_INDEX_URL",
        "PIP_NO_INDEX",
    )
    for key in banned:
        monkeypatch.setenv(key, "should-not-leak")

    def runner(
        argv: list[str],
        *,
        timeout: float = 0.0,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        records.append({"argv": list(argv), "timeout": timeout, "env": env, "cwd": cwd})
        if "venv" in argv:
            time.sleep(0.03)
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    cache = EnvironmentCache(
        _config(
            tmp_path / "cache",
            wheelhouse=str(wheelhouse),
            budgets=Budgets(install_timeout=2.0),
        ),
        time_fn=FakeClock(),
        command_runner=runner,
    )
    cache.interpreter_for(_resolved(wheel))

    assert len(records) >= 3
    cwds = {record["cwd"] for record in records}
    assert len(cwds) == 1
    cwd = next(iter(cwds))
    assert isinstance(cwd, str)
    assert Path(cwd).parent == Path(cache.cache_root) / "tmp"
    key = _cache_key(_key_inputs(_resolved(wheel)))
    assert Path(cwd).name.startswith(f"build-{key}-")
    for record in records:
        argv = record["argv"]
        assert isinstance(argv, list)
        assert "-I" in argv
        env = record["env"]
        assert isinstance(env, dict)
        assert "PATH" in env
        for banned_key in banned:
            assert banned_key not in env
        assert not any(name.startswith("PIP_") for name in env)
    timeouts = [float(record["timeout"]) for record in records]
    assert all(0.0 < value <= 2.0 for value in timeouts)
    assert timeouts[-1] < timeouts[0]


def test_pip_probe_unexpected_failure_is_error_not_unzip(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)
    calls: list[list[str]] = []

    def runner(
        argv: list[str],
        *,
        timeout: float = 0.0,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        calls.append(list(argv))
        if "venv" in argv:
            os.makedirs(argv[-1], exist_ok=True)
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        if "pip" in argv and "--version" in argv:
            return subprocess.CompletedProcess(argv, 2, stdout="", stderr="boom")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    cache = EnvironmentCache(
        _config(tmp_path / "cache", wheelhouse=str(wheelhouse)),
        time_fn=FakeClock(),
        command_runner=runner,
    )
    with pytest.raises(DependencyError) as excinfo:
        cache.interpreter_for(_resolved(wheel))
    assert excinfo.value.reason == "pip-probe-failed"
    assert not any("-c" in argv for argv in calls)
    assert list((Path(cache.cache_root) / "envs").iterdir()) == []
    assert list((Path(cache.cache_root) / "tmp").iterdir()) == []


def test_unzip_rejects_incompatible_wheel_tag(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    _, wheel_path = _make_raw_wheel(
        wheelhouse,
        [("mymod.py", b"X = 1\n", None)],
        wheel_tags=("py2-none-any",),
    )
    venv, purelib, scripts = _venv_like(tmp_path)
    platlib = venv / "plat"
    platlib.mkdir()
    with pytest.raises(DependencyError) as excinfo:
        _unzip_paths(
            tmp_path,
            [wheel_path],
            purelib=purelib,
            platlib=platlib,
            scripts=scripts,
            venv=venv,
        )
    assert excinfo.value.reason == "incompatible-wheel"
    assert not (purelib / "mymod.py").exists()
    assert not (platlib / "mymod.py").exists()


def test_unzip_honours_root_is_purelib_and_writes_installer_record(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    _, wheel_path = _make_raw_wheel(
        wheelhouse,
        [("mymod.py", b"X = 1\n", None)],
        root_is_purelib=False,
    )
    venv = tmp_path / "venv"
    purelib = venv / "pure"
    platlib = venv / "plat"
    scripts = venv / "bin"
    purelib.mkdir(parents=True)
    platlib.mkdir()
    scripts.mkdir()
    _unzip_paths(
        tmp_path,
        [wheel_path],
        purelib=purelib,
        platlib=platlib,
        scripts=scripts,
        venv=venv,
    )
    assert not (purelib / "mymod.py").exists()
    assert (platlib / "mymod.py").read_bytes() == b"X = 1\n"
    dist_info = platlib / "rawpkg-1.0.0.dist-info"
    assert (dist_info / "INSTALLER").read_text(encoding="utf-8") == "codecell\n"
    rows = list(csv.reader(io.StringIO((dist_info / "RECORD").read_text(encoding="utf-8"))))
    records = {row[0]: (row[1], row[2]) for row in rows}
    digest = base64.urlsafe_b64encode(hashlib.sha256(b"X = 1\n").digest()).rstrip(b"=")
    assert records["mymod.py"] == (f"sha256={digest.decode()}", "6")
    assert "rawpkg-1.0.0.dist-info/INSTALLER" in records
    assert records["rawpkg-1.0.0.dist-info/RECORD"] == ("", "")


def test_unzip_file_directory_collisions_are_dependency_errors(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    cases = [
        [("pkg", b"file", None), ("pkg/mod.py", b"x", None)],
        [("pkg/mod.py", b"x", None), ("pkg", b"file", None)],
    ]
    for index, members in enumerate(cases):
        venv, site, scripts = _venv_like(tmp_path / f"case{index}")
        _, wheel_path = _make_raw_wheel(wheelhouse, members, name=f"rawpkg{index}")
        with pytest.raises(DependencyError) as excinfo:
            _unzip_wheel(
                tmp_path / f"case{index}",
                venv,
                site,
                scripts,
                wheel_path,
                wheelhouse=wheelhouse,
            )
        assert excinfo.value.reason == "unsafe-wheel"


def test_unzip_only_generates_scripts_for_extracted_dist_infos(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    _, wheel_path = _make_raw_wheel(
        wheelhouse,
        [
            ("mymod.py", b"def main():\n    return 0\n", None),
            (
                "rawpkg-1.0.0.dist-info/entry_points.txt",
                b"[console_scripts]\nmytool = mymod:main\n",
                None,
            ),
        ],
    )
    venv, site, scripts = _venv_like(tmp_path)
    pip_info = site / "pip-99.0.dist-info"
    pip_info.mkdir()
    (pip_info / "entry_points.txt").write_text(
        "[console_scripts]\npip = pip:main\npip3 = pip:main\n", encoding="utf-8"
    )
    (scripts / "pip").write_text("existing-pip\n", encoding="utf-8")
    (scripts / "pip3").write_text("existing-pip3\n", encoding="utf-8")
    _unzip_wheel(
        tmp_path,
        venv,
        site,
        scripts,
        wheel_path,
        wheelhouse=wheelhouse,
    )
    assert (scripts / "pip").read_text(encoding="utf-8") == "existing-pip\n"
    assert (scripts / "pip3").read_text(encoding="utf-8") == "existing-pip3\n"
    script_name = "mytool" if os.name == "posix" else "mytool.py"
    assert (scripts / script_name).read_text(encoding="utf-8").splitlines()[0] == "#!fake-python"


def test_unzip_duplicate_console_script_name_refused(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    _, first = _make_raw_wheel(
        wheelhouse,
        [
            ("mod1.py", b"def main():\n    return 0\n", None),
            (
                "rawpkg1-1.0.0.dist-info/entry_points.txt",
                b"[console_scripts]\nsame = mod1:main\n",
                None,
            ),
        ],
        name="rawpkg1",
    )
    _, second = _make_raw_wheel(
        wheelhouse,
        [
            ("mod2.py", b"def main():\n    return 0\n", None),
            (
                "rawpkg2-1.0.0.dist-info/entry_points.txt",
                b"[console_scripts]\nsame = mod2:main\n",
                None,
            ),
        ],
        name="rawpkg2",
    )
    venv, site, scripts = _venv_like(tmp_path)
    with pytest.raises(DependencyError) as excinfo:
        _unzip_paths(
            tmp_path,
            [first, second],
            purelib=site,
            platlib=site,
            scripts=scripts,
            venv=venv,
        )
    assert excinfo.value.reason == "unsafe-wheel"


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink semantics")
def test_symlinked_manifests_dir_is_refused_at_cache_construction(tmp_path: Path) -> None:
    root = tmp_path / "cache"
    root.mkdir(mode=0o700)
    target = tmp_path / "outside"
    target.mkdir()
    (root / "manifests").symlink_to(target, target_is_directory=True)
    with pytest.raises(IntegrityError) as excinfo:
        EnvironmentCache(_config(root), time_fn=FakeClock())
    assert excinfo.value.reason == "symlink"
    assert list(target.iterdir()) == []
    assert not (root / "envs").exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode semantics")
def test_cache_construction_creates_and_validates_layout_dirs(tmp_path: Path) -> None:
    root = tmp_path / "cache"
    cache = EnvironmentCache(_config(root), time_fn=FakeClock())
    for name in ("envs", "tmp", "locks", "manifests"):
        directory = Path(cache.cache_root) / name
        assert directory.is_dir()
        assert directory.stat().st_mode & 0o777 == 0o700


def test_lease_attach_failure_removes_marker_and_empty_inuse(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache = EnvironmentCache(_config(tmp_path / "cache"), time_fn=FakeClock())
    entry = tmp_path / "entry"
    entry.mkdir()
    lease = deps_env.Lease(cache, str(entry), str(entry / "python"))

    def failing_write(fd: int, data: bytes) -> int:
        raise OSError("disk full")

    monkeypatch.setattr(deps_env.os, "write", failing_write)
    with pytest.raises(OSError):
        lease._attach()
    assert not (entry / "inuse").exists()
    assert list(entry.glob("inuse/*")) == []
    assert lease._thread is None
    assert lease._attached is False


def test_lease_for_releases_when_ensure_entry_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache = EnvironmentCache(_config(tmp_path / "cache"), time_fn=FakeClock())
    resolved = _resolved()
    captured: dict[str, object] = {}

    def failing_ensure(self: EnvironmentCache, target: ResolvedSet, *, lease=None) -> str:
        assert lease is not None
        captured["lease"] = lease
        os.makedirs(lease.entry_dir, mode=0o700, exist_ok=True)
        lease._attach()
        raise DependencyError("boom", reason="test-failure")

    monkeypatch.setattr(EnvironmentCache, "_ensure_entry", failing_ensure)
    with pytest.raises(DependencyError) as excinfo:
        cache.lease_for(resolved)
    assert excinfo.value.reason == "test-failure"
    lease = captured["lease"]
    assert isinstance(lease, deps_env.Lease)
    assert lease._released is True
    assert not Path(lease.entry_dir, "inuse").exists()
    assert list(Path(lease.entry_dir).glob("inuse/*")) == []


def test_sweep_removes_malformed_manifest_index_without_raising(tmp_path: Path) -> None:
    clock = FakeClock()
    cache = EnvironmentCache(
        _config(tmp_path / "cache", entry_idle_ttl=10.0, cache_ttl=20.0), time_fn=clock
    )
    manifests = Path(cache.cache_root) / "manifests"
    expired = manifests / "expired.json"
    expired.write_text(
        json.dumps({"created": clock.now - 100.0, "last_used": clock.now - 100.0}),
        encoding="utf-8",
    )
    malformed = manifests / "malformed.json"
    malformed.write_text("{not json", encoding="utf-8")
    huge = manifests / "huge.json"
    huge.write_text('{"created": ' + str(10**400) + ', "last_used": 1.0}', encoding="utf-8")
    deep = manifests / "deep.json"
    deep.write_text("[" * 2000 + "]" * 2000, encoding="utf-8")
    removed = cache.sweep(force=True)
    assert removed >= 4
    for path in (expired, malformed, huge, deep):
        assert not path.exists()


def test_size_cap_evicts_oldest_manifest_index_files(tmp_path: Path) -> None:
    clock = FakeClock()
    root = tmp_path / "cache"
    cache = EnvironmentCache(_config(root, cache_max_bytes=10_000), time_fn=clock)
    manifests = Path(cache.cache_root) / "manifests"
    files = []
    for index, age in enumerate((300.0, 200.0, 100.0)):
        path = manifests / f"entry{index}.json"
        path.write_text(
            json.dumps(
                {
                    "created": clock.now,
                    "last_used": clock.now,
                    "pad": "x" * 90,
                }
            ),
            encoding="utf-8",
        )
        os.utime(path, (clock.now - age, clock.now - age))
        files.append(path)
    sizes = [path.stat().st_size for path in files]
    limit = sum(sizes) - sizes[0]
    cache = EnvironmentCache(_config(root, cache_max_bytes=limit), time_fn=clock)
    assert not files[0].exists()
    assert files[1].exists() and files[2].exists()
    assert (Path(cache.cache_root) / "manifests").is_dir()
