"""Tests for admission control and concurrency limits (#54).

These tests are CI-only and were not run on a developer laptop.  They use
deterministic measurement hooks and real subprocesses only for short
integration checks.
"""

from __future__ import annotations

import math
import pickle
import threading
import time
from pathlib import Path

import pytest

import codecell
import codecell.deps._deps_runtime as deps_runtime
import codecell.runtime._admission as admission
import codecell.runtime._runtime as runtime_module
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
from codecell.runtime._admission import (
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


class _SequenceClock:
    """Deterministic clock returning provided values, then a large fallback."""

    def __init__(self, *values: float, after: float = 1.0e9) -> None:
        self._values = iter(values)
        self._after = after

    def __call__(self) -> float:
        return next(self._values, self._after)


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
    configure_admission(max_concurrent=1, max_queued=0, wait_timeout=5.0, capacity_units=100)
    held = acquire_execution(code="")
    try:
        started = time.monotonic()
        with pytest.raises(AdmissionRejected) as excinfo:
            acquire_execution(code="")
        assert excinfo.value.reason == "concurrency"
        # A bug that waited would sleep for wait_timeout (5 s); keep a wide bound.
        assert time.monotonic() - started < 2.0
    finally:
        held.release()


def test_bounded_queue_waits_and_rejects_when_full() -> None:
    configure_admission(max_concurrent=1, max_queued=1, wait_timeout=2.0, capacity_units=100)
    entered = threading.Event()
    admission._set_queue_wait_hook_for_tests(entered.set)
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
        assert entered.wait(2.0)
        assert _snapshot()["queued"] == 1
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
        admission._set_queue_wait_hook_for_tests(None)
        held.release()
        thread.join(1.0)
    assert _snapshot()["active"] == 0
    assert _snapshot()["queued"] == 0
    assert _snapshot()["reserved"] == 0.0


def test_queue_wait_timeout_rejection() -> None:
    configure_admission(max_concurrent=1, max_queued=1, wait_timeout=0.05, capacity_units=100)
    held = acquire_execution(code="")
    # deadline = 0.0 + 0.05; remaining = 0.001 (queues and waits briefly);
    # the next clock reading is past the deadline, so the loop times out.
    admission._set_clock_for_tests(_SequenceClock(0.0, 0.049))
    try:
        with pytest.raises(AdmissionRejected) as excinfo:
            acquire_execution(code="")
        assert excinfo.value.reason == "timeout"
        assert _snapshot()["queued"] == 0
    finally:
        held.release(measured=False)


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
    hook_calls: list[object] = []

    def hook(ctx: object) -> ExecutionMeasurement:
        hook_calls.append(ctx)
        return ExecutionMeasurement(wall_seconds=100.0)

    admission._set_measurement_hook_for_tests(hook)

    def boom(*args: object, **kwargs: object) -> None:
        raise RuntimeError("spawn boom")

    monkeypatch.setattr(runtime_module, "_posix_spawn_session", boom)
    monkeypatch.setattr(runtime_module.subprocess, "Popen", boom)
    with pytest.raises(RuntimeError, match="spawn boom"):
        runtime.execute("print(1)")
    snapshot = _snapshot()
    assert snapshot["active"] == 0
    assert snapshot["reserved"] == 0.0
    # A failed spawn never executed a child, so it must not feed the EWMA.
    assert hook_calls == []
    assert snapshot["factors"] == {"plain": 1.0, "dependencies": 1.0}
    assert snapshot["consumed"] == 0.0
    assert snapshot["refunded"] == 0.0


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


def test_real_runtime_concurrency_cap_with_threads(tmp_path: Path) -> None:
    configure_admission(max_concurrent=2, max_queued=0, wait_timeout=0.0, capacity_units=100)
    stop = tmp_path / "stop"
    worker_code = (
        "import os, time\n"
        f"while not os.path.exists({str(stop)!r}):\n"
        "    time.sleep(0.01)\n"
        "print('ok')\n"
    )
    admitted = threading.Event()
    admitted_count = 0

    def on_acquire() -> None:
        nonlocal admitted_count
        admitted_count += 1
        if admitted_count >= 2:
            admitted.set()

    admission._set_acquire_hook_for_tests(on_acquire)
    runtime = SubprocessRuntime(NullValidator("python"))
    results: list[object] = []
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            results.append(runtime.execute(worker_code, timeout=20))
        except BaseException as exc:  # pragma: no cover - asserted below
            errors.append(exc)

    threads = [threading.Thread(target=worker, name=f"admission-worker-{i}") for i in range(2)]
    for thread in threads:
        thread.start()
    try:
        assert admitted.wait(5.0)
        assert _snapshot()["active"] == 2
        with pytest.raises(AdmissionRejected) as excinfo:
            runtime.execute("print(1)", timeout=10)
        assert excinfo.value.reason == "concurrency"
        assert _snapshot()["active"] == 2
    finally:
        stop.write_text("stop", encoding="utf-8")
        admission._set_acquire_hook_for_tests(None)
        for thread in threads:
            thread.join(20.0)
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


def test_admission_rejected_is_picklable() -> None:
    exc = AdmissionRejected("too large", reason="budget", estimated_units=12.5)
    clone = pickle.loads(pickle.dumps(exc))
    assert type(clone) is AdmissionRejected
    assert str(clone) == "too large"
    assert clone.reason == "budget"
    assert clone.estimated_units == 12.5
    default = AdmissionRejected("plain")
    assert default.reason == "unknown"
    default_clone = pickle.loads(pickle.dumps(default))
    assert default_clone.reason == "unknown"
    assert default_clone.estimated_units == 0.0


def test_payload_overflow_is_budget_rejection() -> None:
    configure_admission(
        max_concurrent=1,
        wait_timeout=0.0,
        capacity_units=100.0,
        timeout_units_per_second=1_000_000_000.0,
    )
    config = get_admission_config()
    assert math.isinf(
        admission._payload_units(
            config, code="", stdin_bytes=None, dependency_count=0, timeout=1e308
        )
    )
    with pytest.raises(AdmissionRejected) as excinfo:
        acquire_execution(code="", timeout=1e308)
    assert excinfo.value.reason == "budget"
    assert math.isinf(excinfo.value.estimated_units)
    assert _snapshot()["active"] == 0
    assert _snapshot()["reserved"] == 0.0
    gate = admission._get_gate()
    for payload in (math.inf, math.nan, -1.0):
        with pytest.raises(AdmissionRejected) as excinfo:
            gate.acquire(payload, "plain", None)
        assert excinfo.value.reason == "budget"
        assert math.isinf(excinfo.value.estimated_units)


def test_timeout_estimate_edge_cases() -> None:
    configure_admission(
        max_concurrent=4,
        wait_timeout=0.0,
        capacity_units=100.0,
        base_units=1.0,
        code_units_per_kib=0.0,
        stdin_units_per_kib=0.0,
        dependency_units_per_package=0.0,
        timeout_units_per_second=0.5,
    )
    config = get_admission_config()
    for timeout in (None, -5.0, 0.0, math.inf, -math.inf, math.nan):
        units = admission._payload_units(
            config,
            code="",
            stdin_bytes=None,
            dependency_count=0,
            timeout=timeout,
        )
        assert units == pytest.approx(1.0)
    units = admission._payload_units(
        config,
        code="",
        stdin_bytes=None,
        dependency_count=0,
        timeout=4.0,
    )
    assert units == pytest.approx(3.0)


def test_high_ewma_factor_is_clamped_to_capacity_not_lockout() -> None:
    configure_admission(
        max_concurrent=4,
        wait_timeout=0.0,
        capacity_units=10.0,
        base_units=1.0,
        ewma_alpha=1.0,
    )
    admission._set_measurement_hook_for_tests(
        lambda ctx: ExecutionMeasurement(wall_seconds=1000.0, cpu_seconds=0.0, max_rss_bytes=0)
    )
    with acquire_execution(code="") as reservation:
        assert reservation.reserved_units == pytest.approx(1.0)
    # actual = 1 + 1000 * 0.05 = 51; observed 51/1 -> clamped factor 50.
    assert _snapshot()["factors"]["plain"] == pytest.approx(50.0)
    with acquire_execution(code="") as reservation:
        assert reservation.reserved_units == pytest.approx(10.0)
        assert reservation.payload_units == pytest.approx(1.0)
    assert _snapshot()["factors"]["plain"] == pytest.approx(50.0)
    assert _snapshot()["active"] == 0
    assert _snapshot()["reserved"] == 0.0


def test_provisioning_usage_excluded_from_execution_measurement(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    configure_admission(
        max_concurrent=4,
        wait_timeout=0.0,
        capacity_units=1000.0,
        base_units=1.0,
        ewma_alpha=1.0,
        cpu_units_per_second=1.0,
        wall_units_per_second=0.0,
        rss_units_per_mib=0.0,
    )
    samples = iter([(0.0, 0), (5.0, 0), (5.1, 0)])
    monkeypatch.setattr(admission, "_sample_children_usage", lambda: next(samples))
    admission._set_clock_for_tests(lambda: 100.0)
    with acquire_execution(code="") as reservation:
        reservation.begin_execution()
    snapshot = _snapshot()
    # Only the 0.1 s CPU delta after begin_execution counts, not 5.0 s provisioning.
    assert snapshot["factors"]["plain"] == pytest.approx(1.1)
    assert snapshot["consumed"] == pytest.approx(1.1)
    assert snapshot["refunded"] == 0.0


def test_lease_failure_after_admission_releases_reservation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    configure_admission(
        max_concurrent=1,
        wait_timeout=0.0,
        capacity_units=100.0,
        max_provision=1,
    )
    hook_calls: list[object] = []

    def hook(ctx: object) -> ExecutionMeasurement:
        hook_calls.append(ctx)
        return ExecutionMeasurement(wall_seconds=100.0)

    admission._set_measurement_hook_for_tests(hook)

    def lease_boom(*args: object, **kwargs: object) -> object:
        raise RuntimeError("lease boom")

    monkeypatch.setattr(runtime_module, "lease_dependency_environment", lease_boom)
    runtime = SubprocessRuntime(NullValidator("python"))
    with pytest.raises(RuntimeError, match="lease boom"):
        runtime.execute("print(1)", dependencies="numpy")
    snapshot = _snapshot()
    assert snapshot["active"] == 0
    assert snapshot["reserved"] == 0.0
    assert snapshot["provisioning"] == 0
    assert snapshot["factors"] == {"plain": 1.0, "dependencies": 1.0}
    assert snapshot["consumed"] == 0.0
    assert hook_calls == []


def test_workspace_creation_failure_releases_reservation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    configure_admission(max_concurrent=1, wait_timeout=0.0, capacity_units=100.0)
    workspace = tmp_path / "new-workspace"

    def workspace_boom(path: str) -> None:
        raise ValueError(f"workspace boom: {path}")

    monkeypatch.setattr(runtime_module, "_create_workspace", workspace_boom)
    runtime = SubprocessRuntime(NullValidator("python"))
    with pytest.raises(ValueError, match="workspace boom"):
        runtime.execute("print(1)", workspace=workspace)
    assert not workspace.exists()
    snapshot = _snapshot()
    assert snapshot["active"] == 0
    assert snapshot["reserved"] == 0.0
    assert snapshot["factors"] == {"plain": 1.0, "dependencies": 1.0}
    assert snapshot["consumed"] == 0.0


def test_provisioning_rejection_leaves_no_new_workspace(tmp_path: Path) -> None:
    configure_admission(
        max_concurrent=2,
        max_provision=1,
        wait_timeout=0.0,
        capacity_units=100.0,
    )
    permit = acquire_provisioning()
    workspace = tmp_path / "ws"
    runtime = SubprocessRuntime(NullValidator("python"))
    try:
        with pytest.raises(AdmissionRejected) as excinfo:
            runtime.execute("print(1)", dependencies="numpy", workspace=workspace)
        assert excinfo.value.reason == "provisioning"
        assert not workspace.exists()
    finally:
        permit.release()
    assert _snapshot()["active"] == 0
    assert _snapshot()["reserved"] == 0.0
    assert _snapshot()["provisioning"] == 0


def test_nested_execute_from_ipc_tool_callback_is_rejected_not_deadlocked() -> None:
    configure_admission(
        max_concurrent=1,
        max_queued=0,
        wait_timeout=0.0,
        capacity_units=100.0,
    )
    runtime = IpcSubprocessRuntime(NullValidator("python"))

    def nested_tool() -> str:
        try:
            runtime.execute("print('inner')", timeout=5)
        except AdmissionRejected as exc:
            return f"rejected:{exc.reason}"
        return "admitted"

    result = runtime.execute(
        "print(nested_tool())",
        namespace={"nested_tool": nested_tool},
        timeout=15,
    )
    assert result.return_code == 0
    assert result.stdout.strip() == "rejected:concurrency"
    assert _snapshot()["active"] == 0
    assert _snapshot()["reserved"] == 0.0


def test_keyboard_interrupt_during_queue_wait_releases_slot() -> None:
    configure_admission(
        max_concurrent=1,
        max_queued=1,
        wait_timeout=5.0,
        capacity_units=100.0,
    )

    def interrupt() -> None:
        raise KeyboardInterrupt()

    held = acquire_execution(code="")
    admission._set_queue_wait_hook_for_tests(interrupt)
    try:
        with pytest.raises(KeyboardInterrupt):
            acquire_execution(code="")
        assert _snapshot()["queued"] == 0
        assert _snapshot()["active"] == 1
    finally:
        admission._set_queue_wait_hook_for_tests(None)
        held.release(measured=False)
    assert _snapshot()["active"] == 0
    assert _snapshot()["reserved"] == 0.0
    with acquire_execution(code="") as reservation:
        assert reservation.payload_units > 0
    assert _snapshot()["active"] == 0


def test_default_max_concurrent_saturation() -> None:
    config = get_admission_config()
    assert config.max_concurrent == 4
    assert config.max_queued == 0
    reservations = [acquire_execution(code="") for _ in range(4)]
    try:
        assert _snapshot()["active"] == 4
        with pytest.raises(AdmissionRejected) as excinfo:
            acquire_execution(code="")
        assert excinfo.value.reason == "concurrency"
        assert _snapshot()["active"] == 4
    finally:
        for reservation in reservations:
            reservation.release(measured=False)
    assert _snapshot()["active"] == 0
    assert _snapshot()["reserved"] == 0.0


def test_multiple_queued_waiters_are_eventually_admitted() -> None:
    configure_admission(
        max_concurrent=1,
        max_queued=2,
        wait_timeout=5.0,
        capacity_units=100.0,
    )
    held = acquire_execution(code="")
    queued_entered = threading.Event()
    queued_count = 0
    count_lock = threading.Lock()

    def on_queue_wait() -> None:
        nonlocal queued_count
        with count_lock:
            queued_count += 1
            if queued_count >= 2:
                queued_entered.set()

    admission._set_queue_wait_hook_for_tests(on_queue_wait)
    acquired = 0
    errors: list[BaseException] = []
    both_done = threading.Event()
    acquired_lock = threading.Lock()

    def waiter() -> None:
        nonlocal acquired
        try:
            with acquire_execution(code=""), acquired_lock:
                acquired += 1
                if acquired == 2:
                    both_done.set()
        except BaseException as exc:  # pragma: no cover - asserted below
            errors.append(exc)

    threads = [threading.Thread(target=waiter, name=f"admission-queued-{i}") for i in range(2)]
    for thread in threads:
        thread.start()
    try:
        assert queued_entered.wait(5.0)
        assert _snapshot()["queued"] == 2
        with pytest.raises(AdmissionRejected) as excinfo:
            acquire_execution(code="")
        assert excinfo.value.reason == "queue_full"
        held.release(measured=False)
        assert both_done.wait(5.0)
    finally:
        admission._set_queue_wait_hook_for_tests(None)
        held.release(measured=False)
        for thread in threads:
            thread.join(5.0)
    assert not errors
    assert acquired == 2
    assert _snapshot()["active"] == 0
    assert _snapshot()["queued"] == 0
    assert _snapshot()["reserved"] == 0.0


def test_reservation_release_is_idempotent_and_thread_safe() -> None:
    configure_admission(max_concurrent=2, wait_timeout=0.0, capacity_units=100.0)
    reservation = acquire_execution(code="")
    barrier = threading.Barrier(2)
    errors: list[BaseException] = []

    def releaser() -> None:
        try:
            barrier.wait(2.0)
            reservation.release(measured=False)
        except BaseException as exc:  # pragma: no cover - asserted below
            errors.append(exc)

    threads = [threading.Thread(target=releaser) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(5.0)
    assert not errors
    assert _snapshot()["active"] == 0
    assert _snapshot()["reserved"] == 0.0
    assert _snapshot()["completed"] == 1
    reservation.release(measured=False)
    assert _snapshot()["completed"] == 1


def test_reservation_release_retries_after_gate_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    configure_admission(max_concurrent=1, wait_timeout=0.0, capacity_units=100.0)
    reservation = acquire_execution(code="")
    gate = admission._get_gate()
    original = gate.release_reservation
    calls = 0

    def flaky(res: object, actual: float | None) -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("gate boom")
        original(res, actual)  # type: ignore[arg-type]

    monkeypatch.setattr(gate, "release_reservation", flaky)
    with pytest.raises(RuntimeError, match="gate boom"):
        reservation.release(measured=False)
    assert _snapshot()["active"] == 1
    reservation.release(measured=False)
    assert _snapshot()["active"] == 0
    assert _snapshot()["reserved"] == 0.0


def test_invalid_env_error_previews_long_value(monkeypatch: pytest.MonkeyPatch) -> None:
    huge = "x" * 5000
    monkeypatch.setenv("CODECELL_ADMISSION_WAIT_TIMEOUT", huge)
    with pytest.raises(ValueError) as excinfo:
        get_admission_config()
    message = str(excinfo.value)
    assert huge not in message
    assert "chars)" in message
    assert len(message) < 300


def test_invalid_env_reports_deterministic_first_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CODECELL_MAX_CONCURRENT", "bad")
    monkeypatch.setenv("CODECELL_ADMISSION_WAIT_TIMEOUT", "bad")
    with pytest.raises(ValueError, match="CODECELL_MAX_CONCURRENT"):
        get_admission_config()
