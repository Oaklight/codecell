"""Tests for admission control and concurrency limits (#54).

These tests are CI-only and were not run on a developer laptop.  They use
deterministic measurement hooks and real subprocesses only for short
integration checks.
"""

from __future__ import annotations

import math
import threading
import time
from pathlib import Path

import pytest

import codecell
import codecell._admission as admission
import codecell._deps_runtime as deps_runtime
import codecell._runtime as runtime_module
from codecell import (
    AdmissionConfig,
    AdmissionRejected,
    ConfigurationSealedError,
    IpcSubprocessRuntime,
    NullValidator,
    SubprocessRuntime,
    configure_admission,
    configure_dependencies,
    get_admission_config,
)
from codecell._admission import (
    ExecutionMeasurement,
    acquire_execution,
    acquire_provisioning,
)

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
def _isolated_admission(monkeypatch: pytest.MonkeyPatch):
    for name in _ADMISSION_ENV:
        monkeypatch.delenv(name, raising=False)
    admission._reset_for_tests()
    deps_runtime._reset_for_tests()
    yield
    admission._reset_for_tests()
    deps_runtime._reset_for_tests()


def _snapshot() -> dict[str, object]:
    return admission._snapshot_for_tests()


def _wait_for(predicate, timeout: float = 2.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.005)
    return predicate()


def test_admission_config_defaults_and_export() -> None:
    config = get_admission_config()
    assert isinstance(config, AdmissionConfig)
    assert config.max_concurrent == 4
    assert config.max_queued == 0
    assert config.wait_timeout == 0.0
    assert config.capacity_units == 64.0
    assert config.max_provision == 1
    assert get_admission_config() is config
    assert codecell.AdmissionRejected is AdmissionRejected
    assert issubclass(AdmissionRejected, RuntimeError)


def test_configure_admission_is_one_shot(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CODECELL_MAX_CONCURRENT", "2")
    monkeypatch.setenv("CODECELL_MAX_QUEUED", "3")
    config = configure_admission(wait_timeout=0.5)
    assert config.max_concurrent == 2
    assert config.max_queued == 3
    assert config.wait_timeout == 0.5
    monkeypatch.setenv("CODECELL_MAX_CONCURRENT", "9")
    assert get_admission_config() is config
    assert get_admission_config().max_concurrent == 2
    with pytest.raises(ConfigurationSealedError):
        configure_admission()


def test_get_admission_config_seals_env_once(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CODECELL_ADMISSION_CAPACITY_UNITS", "128")
    monkeypatch.setenv("CODECELL_ADMISSION_MAX_PROVISION", "2")
    config = get_admission_config()
    assert config.capacity_units == 128.0
    assert config.max_provision == 2
    monkeypatch.setenv("CODECELL_ADMISSION_CAPACITY_UNITS", "999")
    assert get_admission_config() is config
    assert get_admission_config().capacity_units == 128.0
    with pytest.raises(ConfigurationSealedError):
        configure_admission()


def test_empty_env_is_unset_and_explicit_none_uses_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CODECELL_MAX_CONCURRENT", "   ")
    monkeypatch.setenv("CODECELL_ADMISSION_WAIT_TIMEOUT", "2")
    config = configure_admission(wait_timeout=None)
    assert config.max_concurrent == 4
    assert config.wait_timeout == 0.0


@pytest.mark.parametrize(
    "overrides",
    [
        {"max_concurrent": 0},
        {"max_concurrent": True},
        {"max_concurrent": "2"},
        {"max_queued": -1},
        {"max_provision": 0},
        {"wait_timeout": -0.1},
        {"capacity_units": 0.0},
        {"ewma_alpha": 0.0},
        {"ewma_alpha": 1.5},
        {"wait_timeout": float("nan")},
        {"unknown": 1},
    ],
)
def test_invalid_admission_overrides(overrides: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        configure_admission(**overrides)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("CODECELL_MAX_CONCURRENT", "0"),
        ("CODECELL_MAX_CONCURRENT", "abc"),
        ("CODECELL_MAX_QUEUED", "-1"),
        ("CODECELL_ADMISSION_WAIT_TIMEOUT", "nan"),
        ("CODECELL_ADMISSION_WAIT_TIMEOUT", "-1"),
        ("CODECELL_ADMISSION_CAPACITY_UNITS", "0"),
        ("CODECELL_ADMISSION_EWMA_ALPHA", "1.5"),
        ("CODECELL_ADMISSION_MAX_PROVISION", "0"),
    ],
)
def test_invalid_admission_env(monkeypatch: pytest.MonkeyPatch, name: str, value: str) -> None:
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError):
        get_admission_config()


def test_concurrency_cap_rejects_third_without_queueing() -> None:
    configure_admission(max_concurrent=2, max_queued=0, wait_timeout=0.0, capacity_units=100)
    first = acquire_execution(code="")
    second = acquire_execution(code="")
    try:
        assert _snapshot()["active"] == 2
        with pytest.raises(AdmissionRejected) as excinfo:
            acquire_execution(code="")
        assert excinfo.value.reason == "concurrency"
        assert excinfo.value.estimated_units > 0
        assert _snapshot()["active"] == 2
    finally:
        first.release()
        second.release()
    assert _snapshot()["active"] == 0
    assert _snapshot()["reserved"] == 0.0


def test_wait_timeout_without_queue_refuses_immediately() -> None:
    configure_admission(max_concurrent=1, max_queued=0, wait_timeout=1.0, capacity_units=100)
    held = acquire_execution(code="")
    try:
        started = time.monotonic()
        with pytest.raises(AdmissionRejected) as excinfo:
            acquire_execution(code="")
        assert excinfo.value.reason == "concurrency"
        assert time.monotonic() - started < 0.5
    finally:
        held.release()


def test_bounded_queue_waits_and_rejects_when_full() -> None:
    configure_admission(max_concurrent=1, max_queued=1, wait_timeout=2.0, capacity_units=100)
    held = acquire_execution(code="")
    outcome: dict[str, object] = {}

    def waiter() -> None:
        try:
            outcome["reservation"] = acquire_execution(code="")
        except BaseException as exc:  # pragma: no cover - asserted below
            outcome["error"] = exc

    thread = threading.Thread(target=waiter, name="admission-waiter")
    thread.start()
    try:
        assert _wait_for(lambda: _snapshot()["queued"] == 1)
        with pytest.raises(AdmissionRejected) as excinfo:
            acquire_execution(code="")
        assert excinfo.value.reason == "queue_full"
        assert _snapshot()["queued"] == 1
        held.release()
        thread.join(3.0)
        assert not thread.is_alive()
        assert "error" not in outcome
        reservation = outcome.get("reservation")
        assert reservation is not None
        reservation.release()
    finally:
        held.release()
        thread.join(1.0)
    assert _snapshot()["active"] == 0
    assert _snapshot()["queued"] == 0
    assert _snapshot()["reserved"] == 0.0


def test_queue_wait_timeout_rejection() -> None:
    configure_admission(max_concurrent=1, max_queued=1, wait_timeout=0.05, capacity_units=100)
    held = acquire_execution(code="")
    try:
        started = time.monotonic()
        with pytest.raises(AdmissionRejected) as excinfo:
            acquire_execution(code="")
        assert excinfo.value.reason == "timeout"
        elapsed = time.monotonic() - started
        assert elapsed >= 0.03
        assert elapsed < 2.0
        assert _snapshot()["queued"] == 0
    finally:
        held.release()


def test_capacity_full_is_reason_capacity_and_oversized_is_budget() -> None:
    configure_admission(
        max_concurrent=4,
        max_queued=0,
        wait_timeout=0.0,
        capacity_units=5.0,
        base_units=1.0,
        code_units_per_kib=1.0,
    )
    held = acquire_execution(code="x" * 2048)  # 3 units
    try:
        with pytest.raises(AdmissionRejected) as excinfo:
            acquire_execution(code="x" * 3072)  # 1 + 3 = 4 -> 3 + 4 = 7 > 5
        assert excinfo.value.reason == "capacity"
        with pytest.raises(AdmissionRejected) as excinfo:
            acquire_execution(code="x" * 10240)  # 1 + 10 = 11 > 5 alone
        assert excinfo.value.reason == "budget"
        assert excinfo.value.estimated_units > 5.0
    finally:
        held.release()


def test_exception_and_keyboard_interrupt_release_reservation() -> None:
    configure_admission(max_concurrent=1, max_queued=0, wait_timeout=0.0, capacity_units=100)
    with pytest.raises(RuntimeError, match="boom"), acquire_execution(code=""):
        assert _snapshot()["active"] == 1
        raise RuntimeError("boom")
    assert _snapshot()["active"] == 0
    assert _snapshot()["reserved"] == 0.0
    with pytest.raises(KeyboardInterrupt), acquire_execution(code=""):
        assert _snapshot()["active"] == 1
        raise KeyboardInterrupt()
    assert _snapshot()["active"] == 0
    assert _snapshot()["reserved"] == 0.0


def test_oversized_payload_rejected_before_spawn(tmp_path: Path) -> None:
    configure_admission(
        max_concurrent=2,
        wait_timeout=0.0,
        capacity_units=5.0,
        base_units=1.0,
        code_units_per_kib=1.0,
    )
    marker = tmp_path / "ran.txt"
    code = f"open({str(marker)!r}, 'w').write('ran')\n# " + ("x" * 6000)
    runtime = SubprocessRuntime(NullValidator("python"))
    with pytest.raises(AdmissionRejected) as excinfo:
        runtime.execute(code)
    assert excinfo.value.reason == "budget"
    assert not marker.exists()
    assert _snapshot()["active"] == 0
    assert _snapshot()["reserved"] == 0.0


@pytest.mark.parametrize("runtime_cls", [SubprocessRuntime, IpcSubprocessRuntime])
def test_runtime_rejection_spawns_nothing_and_leaks_no_thread(
    runtime_cls: type[SubprocessRuntime] | type[IpcSubprocessRuntime],
    tmp_path: Path,
) -> None:
    configure_admission(max_concurrent=1, max_queued=0, wait_timeout=0.0, capacity_units=100)
    held = acquire_execution(code="")
    marker = tmp_path / "ran.txt"
    runtime = runtime_cls(NullValidator("python"))
    code = f"open({str(marker)!r}, 'w').write('ran')"
    before_threads = threading.active_count()
    try:
        with pytest.raises(AdmissionRejected) as excinfo:
            runtime.execute(code, timeout=5)
        assert excinfo.value.reason == "concurrency"
        assert threading.active_count() <= before_threads
    finally:
        held.release()
    assert not marker.exists()
    assert _snapshot()["active"] == 0
    assert _snapshot()["reserved"] == 0.0


def test_provisioning_cap_refuses_and_recovers() -> None:
    configure_admission(max_provision=1, wait_timeout=0.0, capacity_units=100)
    permit = acquire_provisioning()
    try:
        assert _snapshot()["provisioning"] == 1
        with pytest.raises(AdmissionRejected) as excinfo:
            acquire_provisioning()
        assert excinfo.value.reason == "provisioning"
    finally:
        permit.release()
    assert _snapshot()["provisioning"] == 0
    with acquire_provisioning():
        assert _snapshot()["provisioning"] == 1
    assert _snapshot()["provisioning"] == 0


def test_provisioning_rejection_leaks_no_lease_or_cache_entry(tmp_path: Path) -> None:
    cache = tmp_path / "cache"
    configure_dependencies(cache_dir=str(cache), offline=True)
    configure_admission(
        max_concurrent=2,
        max_provision=1,
        wait_timeout=0.0,
        capacity_units=100,
    )
    permit = acquire_provisioning()
    marker = tmp_path / "ran.txt"
    runtime = SubprocessRuntime(NullValidator("python"))
    code = f"open({str(marker)!r}, 'w').write('ran')"
    try:
        with pytest.raises(AdmissionRejected) as excinfo:
            runtime.execute(code, dependencies="numpy")
        assert excinfo.value.reason == "provisioning"
    finally:
        permit.release()
    assert not marker.exists()
    assert not cache.exists()
    assert _snapshot()["active"] == 0
    assert _snapshot()["reserved"] == 0.0
    assert _snapshot()["provisioning"] == 0


def test_runtime_timeout_releases_slot() -> None:
    configure_admission(max_concurrent=1, max_queued=0, wait_timeout=0.0, capacity_units=100)
    runtime = SubprocessRuntime(NullValidator("python"))
    result = runtime.execute("import time; time.sleep(5)", timeout=0.05)
    assert result.timed_out is True
    assert _snapshot()["active"] == 0
    assert _snapshot()["reserved"] == 0.0
    result = runtime.execute("print(42)")
    assert result.return_code == 0
    assert result.stdout.strip() == "42"
    assert _snapshot()["active"] == 0


def test_runtime_spawn_exception_releases_slot(monkeypatch: pytest.MonkeyPatch) -> None:
    configure_admission(max_concurrent=1, max_queued=0, wait_timeout=0.0, capacity_units=100)
    runtime = SubprocessRuntime(NullValidator("python"))

    def boom(*args: object, **kwargs: object) -> None:
        raise RuntimeError("spawn boom")

    monkeypatch.setattr(runtime_module, "_posix_spawn_session", boom)
    monkeypatch.setattr(runtime_module.subprocess, "Popen", boom)
    with pytest.raises(RuntimeError, match="spawn boom"):
        runtime.execute("print(1)")
    assert _snapshot()["active"] == 0
    assert _snapshot()["reserved"] == 0.0


def test_measured_usage_updates_ewma_and_keeps_workloads_separate() -> None:
    configure_admission(
        max_concurrent=4,
        wait_timeout=0.0,
        capacity_units=1000,
        base_units=1.0,
        ewma_alpha=0.5,
    )
    admission._set_measurement_hook_for_tests(
        lambda ctx: ExecutionMeasurement(wall_seconds=1.0, cpu_seconds=2.0, max_rss_bytes=0)
    )
    with acquire_execution(code=""):
        assert _snapshot()["factors"]["plain"] == pytest.approx(1.0)
    factors = _snapshot()["factors"]
    # actual = base(1) + wall(1*0.05) + cpu(2*1.0) = 3.05, payload = 1.0
    assert factors["plain"] == pytest.approx(0.5 * 1.0 + 0.5 * 3.05)
    assert factors["dependencies"] == pytest.approx(1.0)
    with acquire_execution(code="", dependency_count=2) as reservation:
        assert reservation.payload_units == pytest.approx(2.0)
        first_deps_reserved = reservation.reserved_units
    # dependencies workload stays unchanged by a plain measurement? The deps
    # execution itself uses the dependency hook measurement (3.05 units).
    assert first_deps_reserved == pytest.approx(2.0)
    factors = _snapshot()["factors"]
    assert factors["plain"] == pytest.approx(0.5 * 1.0 + 0.5 * 3.05)
    # deps payload 2.0, actual 3.05 -> observed 1.525
    assert factors["dependencies"] == pytest.approx(0.5 * 1.0 + 0.5 * (3.05 / 2.0))


def test_ewma_adapts_and_refunds_difference() -> None:
    configure_admission(
        max_concurrent=4,
        wait_timeout=0.0,
        capacity_units=1000,
        base_units=1.0,
        code_units_per_kib=1.0,
        ewma_alpha=0.5,
    )
    admission._set_measurement_hook_for_tests(
        lambda ctx: ExecutionMeasurement(wall_seconds=0.0, cpu_seconds=0.0, max_rss_bytes=0)
    )
    code = "x" * 4096  # payload = base 1 + 4 KiB * 1.0 = 5.0
    with acquire_execution(code=code) as reservation:
        assert reservation.reserved_units == pytest.approx(5.0)
    snapshot = _snapshot()
    # actual = base_units 1.0; refund = 5.0 - 1.0 = 4.0; observed ratio = 1/5
    assert snapshot["refunded"] == pytest.approx(4.0)
    assert snapshot["consumed"] == pytest.approx(1.0)
    factor = snapshot["factors"]["plain"]
    assert factor == pytest.approx(0.5 * 1.0 + 0.5 * 0.2)
    with acquire_execution(code=code) as reservation:
        assert reservation.reserved_units == pytest.approx(5.0 * factor)
        assert reservation.reserved_units < 5.0


def test_measurement_hook_failure_never_fails_execute() -> None:
    configure_admission(max_concurrent=2, wait_timeout=0.0, capacity_units=100)

    def bad_hook(ctx: object) -> ExecutionMeasurement:
        raise RuntimeError("measurement failed")

    admission._set_measurement_hook_for_tests(bad_hook)
    runtime = SubprocessRuntime(NullValidator("python"))
    result = runtime.execute("print('still ok')")
    assert result.return_code == 0
    assert result.stdout.strip() == "still ok"
    assert _snapshot()["active"] == 0


def test_default_config_allows_sequential_calls_both_runtimes() -> None:
    assert get_admission_config().max_concurrent == 4
    runtimes = [
        SubprocessRuntime(NullValidator("python")),
        IpcSubprocessRuntime(NullValidator("python")),
    ]
    for runtime in runtimes:
        result = runtime.execute("print(6 * 7)", timeout=10)
        assert result.return_code == 0
        assert result.stdout.strip() == "42"
        assert _snapshot()["active"] == 0
        assert _snapshot()["reserved"] == 0.0


def test_real_runtime_concurrency_cap_with_threads() -> None:
    configure_admission(max_concurrent=2, max_queued=0, wait_timeout=0.0, capacity_units=100)
    runtime = SubprocessRuntime(NullValidator("python"))
    results: list[object] = []
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            results.append(
                runtime.execute("import time; time.sleep(0.6); print('ok')", timeout=10)
            )
        except BaseException as exc:  # pragma: no cover - asserted below
            errors.append(exc)

    threads = [threading.Thread(target=worker, name=f"admission-worker-{i}") for i in range(2)]
    for thread in threads:
        thread.start()
    try:
        assert _wait_for(lambda: _snapshot()["active"] == 2)
        started = time.monotonic()
        with pytest.raises(AdmissionRejected) as excinfo:
            runtime.execute("print(1)", timeout=10)
        elapsed = time.monotonic() - started
        assert excinfo.value.reason == "concurrency"
        assert elapsed < 0.3
        assert _snapshot()["active"] == 2
    finally:
        for thread in threads:
            thread.join(10.0)
    assert not errors
    assert len(results) == 2
    assert all(getattr(result, "return_code", 1) == 0 for result in results)
    assert all(getattr(result, "stdout", "").strip() == "ok" for result in results)
    assert _snapshot()["active"] == 0
    assert _snapshot()["reserved"] == 0.0


def test_payload_estimate_components_are_finite() -> None:
    configure_admission(
        max_concurrent=4,
        wait_timeout=0.0,
        capacity_units=1000,
        base_units=1.0,
        code_units_per_kib=0.5,
        stdin_units_per_kib=0.25,
        dependency_units_per_package=2.0,
        timeout_units_per_second=0.1,
    )
    with acquire_execution(
        code="x" * 2048,
        stdin_bytes=b"y" * 4096,
        dependency_count=3,
        timeout=10.0,
    ) as reservation:
        # 1 base + 2 KiB*0.5=1 + 4 KiB*0.25=1 + 3*2=6 + 10*0.1=1 -> 10.0
        assert math.isclose(reservation.payload_units, 10.0)
        assert reservation.workload == "dependencies"
    assert reservation.reserved_units > 0
