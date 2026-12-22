"""Tests for disposable dependency environments, TTL cache and offline mode (#45)."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time
import urllib.request
import zipfile
from pathlib import Path

import pytest

from codecell._deps_env import (
    EnvironmentCache,
    _cache_key,
    _key_inputs,
    _validate_wheelhouse,
    _zip_member_parts,
    default_cache_root,
)
from codecell._deps_types import (
    BudgetExceeded,
    Budgets,
    DependencyError,
    DepsConfig,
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
    python: str = "3.12.0",
    implementation: str = "cpython",
    platform: str = "linux-x86_64",
) -> ResolvedSet:
    return ResolvedSet(
        python=python,
        implementation=implementation,
        platform=platform,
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
    assert default_cache_root(
        "win32", {"LOCALAPPDATA": r"C:\Users\me\AppData\Local", "USERPROFILE": r"C:\Users\me"}
    ) == os.path.join(r"C:\Users\me\AppData\Local", "codecell", "Cache")


def test_config_is_frozen_and_override_wins(tmp_path: Path) -> None:
    config = _config(tmp_path / "override")
    cache = EnvironmentCache(config, time_fn=FakeClock())
    assert cache.cache_root == str(tmp_path / "override")
    assert cache.config is config
    with pytest.raises(AttributeError):
        cache.config = _config(tmp_path / "other")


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
    assert manifest["version"] == 1
    assert manifest["key"] == entry.name
    expected_wheel_digests = hashlib.sha256(
        f"mymod==1.0.0|{wheel.filename}|{wheel.sha256}\n".encode()
    ).hexdigest()
    assert manifest["key_inputs"] == {
        "implementation": "cpython",
        "python": "3.12.0",
        "platform": "linux-x86_64",
        "spec_hash": resolved.spec_hash(),
        "wheel_digests": expected_wheel_digests,
    }
    assert manifest["created"] == clock.now
    assert manifest["last_used"] == clock.now
    paths = [record["path"] for record in manifest["files"]]
    assert paths == sorted(paths)
    assert "manifest.json" not in paths
    module_record = next(
        record for record in manifest["files"] if record["path"].endswith("site-packages/mymod.py")
    )
    assert module_record["sha256"] == hashlib.sha256(b"X = 42\n").hexdigest()
    assert module_record["size"] == len(b"X = 42\n")
    clock.advance(120)
    assert cache.interpreter_for(resolved) == interpreter
    updated = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert updated["created"] == manifest["created"]
    assert updated["last_used"] == clock.now
    assert len(list(envs.iterdir())) == 1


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


def test_budget_timeout_with_slow_installer(tmp_path: Path) -> None:
    def slow_runner(argv: list[str], *, timeout: float = 0.0) -> subprocess.CompletedProcess[str]:
        if "pip" in argv and "install" in argv:
            time.sleep(0.15)
            raise subprocess.TimeoutExpired(argv, timeout)
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)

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


def test_unzip_fallback_when_pip_is_absent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(EnvironmentCache, "_venv_has_pip", lambda self, interpreter: False)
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
        json.dumps({"pid": os.getpid(), "time": clock.now, "token": "active"}),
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
    assert excinfo.value.reason == "cache-root-permissions"

    group = tmp_path / "group"
    group.mkdir()
    group.chmod(0o775)
    with pytest.raises(DependencyError) as excinfo2:
        EnvironmentCache(_config(group), time_fn=FakeClock())
    assert excinfo2.value.reason == "cache-root-permissions"


def test_concurrent_provisioning_builds_once(tmp_path: Path) -> None:
    class _CountingSource:
        def __init__(self, source_dir: Path) -> None:
            self._source_dir = source_dir
            self._lock = threading.Lock()
            self.calls = 0

        def fetch(self, wheel: ResolvedWheel, dest_dir: str) -> str:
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

    threads = [threading.Thread(target=worker, args=(index,)) for index in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=120)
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
) -> tuple[ResolvedWheel, Path]:
    filename = f"{name}-{version}-py3-none-any.whl"
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for member_name, data, mode in members:
            info = zipfile.ZipInfo(member_name)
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
    def runner(argv: list[str], *, timeout: float = 0.0) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 0, stdout=f"{site}\n{scripts}\n", stderr="")

    cache = EnvironmentCache(
        _config(tmp_path / "cache", wheelhouse=str(wheelhouse or wheel_path.parent)),
        time_fn=FakeClock(),
        command_runner=runner,
        **kwargs,  # type: ignore[arg-type]
    )
    cache._unzip_install(str(venv), "fake-python", [str(wheel_path)])
    return cache


@pytest.mark.parametrize(
    "member_name",
    [
        "../escape.py",
        "/absolute.py",
        "C:evil.py",
        "C:/evil.py",
        "dir\\evil.py",
        "pkg/../../escape.py",
    ],
)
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
    monkeypatch.setattr(EnvironmentCache, "_venv_has_pip", lambda self, interpreter: False)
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

    def runner(argv: list[str], *, timeout: float = 0.0) -> subprocess.CompletedProcess[str]:
        calls.append(list(argv))
        if "pip" in argv and "--version" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout="pip 99.0\n", stderr="")
        if "pip" in argv and "install" in argv:
            script = Path(os.path.dirname(argv[0])) / "mytool"
            script.write_text(f"#!{argv[0]}\nprint('ok')\n", encoding="utf-8")
            script.chmod(0o755)
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)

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
    assert cache._read_manifest(str(entry)) is None
    clock.advance(10)
    assert cache.sweep(force=True) == 0
    assert entry.exists()
    clock.advance(601)
    assert cache.sweep(force=True) == 1
    assert not entry.exists()


def test_build_cleanup_on_keyboard_interrupt(tmp_path: Path) -> None:
    wheelhouse = tmp_path / "wheels"
    wheel = _make_wheel(wheelhouse)

    def runner(argv: list[str], *, timeout: float = 0.0) -> subprocess.CompletedProcess[str]:
        if "pip" in argv and "install" in argv:
            raise KeyboardInterrupt
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)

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
