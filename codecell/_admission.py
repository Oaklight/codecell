"""Deployment-time admission control and concurrency limits for ``execute()`` (#54).

The module owns one process-wide :class:`_AdmissionGate` and one sealed
:class:`AdmissionConfig`.  The configuration follows the same one-shot,
immutable-after-startup pattern as ``configure_dependencies``:

- :func:`configure_admission` reads ``CODECELL_*`` variables once and seals a
  frozen :class:`AdmissionConfig`.  A second call raises
  :class:`~codecell._deps_runtime.ConfigurationSealedError`.
- :func:`get_admission_config` returns the sealed config.  If
  :func:`configure_admission` was never called, the first admission operation
  loads and seals the defaults from one environment snapshot; later
  environment changes are ignored.

Admission is advisory.  It bounds how many executions and dependency
provisioning runs this process starts at once, and reserves weighted capacity
units from a cheap payload estimate.  It is not an OS resource limit: memory,
CPU, and disk are still bounded only by the caller's platform controls (see
``THREAT_MODEL.md`` and #30).  After a run, measured wall time, CPU time, and
peak RSS (best effort) feed an EWMA ratio per workload class so future
estimates adapt; measurement failures never fail ``execute()``.

Rejection raises :class:`AdmissionRejected` (a ``RuntimeError``) with
``reason`` one of ``"budget"`` (estimate alone exceeds capacity),
``"concurrency"`` (execution slots full, no waiting configured),
``"capacity"`` (weighted capacity full, no waiting configured),
``"queue_full"`` (waiters already at ``max_queued``), ``"timeout"`` (waited
``wait_timeout`` seconds without a slot), or ``"provisioning"`` (dependency
provisioning limit unavailable within ``wait_timeout``).  A rejected call
spawns no process, takes no cache lease, and writes no cache entry.
"""

from __future__ import annotations

import contextlib
import math
import os
import sys
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, fields

from ._deps_runtime import ConfigurationSealedError

__all__ = [
    "AdmissionConfig",
    "AdmissionRejected",
    "AdmissionReservation",
    "configure_admission",
    "get_admission_config",
]

_MAX_ENV_INT_DIGITS = 20
_MAX_INT = 100_000
_MAX_FLOAT = 1_000_000_000.0
_MIN_FACTOR = 0.05
_MAX_FACTOR = 50.0
_WORKLOADS = ("plain", "dependencies")


@dataclass(frozen=True)
class AdmissionConfig:
    """Frozen deployment-time admission limits and estimator weights.

    Attributes:
        max_concurrent: Maximum concurrent ``execute()`` calls per process.
        max_queued: Maximum callers waiting for a slot; ``0`` refuses instead
            of queueing.
        wait_timeout: Seconds a caller may wait for a slot or provisioning
            permit; ``0`` refuses immediately.
        capacity_units: Total weighted capacity reserved by live executions.
        base_units: Fixed payload estimate per execution.
        code_units_per_kib: Estimated units per KiB of UTF-8 code.
        stdin_units_per_kib: Estimated units per KiB of stdin bytes.
        dependency_units_per_package: Estimated units per parsed manifest
            requirement (advisory package-count estimate).
        timeout_units_per_second: Estimated units per requested timeout second.
        cpu_units_per_second: Measured units per second of child CPU.
        wall_units_per_second: Measured units per second of wall time.
        rss_units_per_mib: Measured units per MiB of peak child RSS.
        ewma_alpha: EWMA weight for the measured/payload ratio in ``(0, 1]``.
        max_provision: Maximum concurrent dependency provisioning runs.
    """

    max_concurrent: int = 4
    max_queued: int = 0
    wait_timeout: float = 0.0
    capacity_units: float = 64.0
    base_units: float = 1.0
    code_units_per_kib: float = 0.01
    stdin_units_per_kib: float = 0.02
    dependency_units_per_package: float = 0.5
    timeout_units_per_second: float = 0.005
    cpu_units_per_second: float = 1.0
    wall_units_per_second: float = 0.05
    rss_units_per_mib: float = 0.25
    ewma_alpha: float = 0.25
    max_provision: int = 1


_CONFIG_FIELD_NAMES = frozenset(field.name for field in fields(AdmissionConfig))
_ENV_NAMES = {
    "max_concurrent": "CODECELL_MAX_CONCURRENT",
    "max_queued": "CODECELL_MAX_QUEUED",
    "wait_timeout": "CODECELL_ADMISSION_WAIT_TIMEOUT",
    "capacity_units": "CODECELL_ADMISSION_CAPACITY_UNITS",
    "base_units": "CODECELL_ADMISSION_BASE_UNITS",
    "code_units_per_kib": "CODECELL_ADMISSION_CODE_UNITS_PER_KIB",
    "stdin_units_per_kib": "CODECELL_ADMISSION_STDIN_UNITS_PER_KIB",
    "dependency_units_per_package": "CODECELL_ADMISSION_DEP_UNITS_PER_PACKAGE",
    "timeout_units_per_second": "CODECELL_ADMISSION_TIMEOUT_UNITS_PER_SECOND",
    "cpu_units_per_second": "CODECELL_ADMISSION_CPU_UNITS_PER_SECOND",
    "wall_units_per_second": "CODECELL_ADMISSION_WALL_UNITS_PER_SECOND",
    "rss_units_per_mib": "CODECELL_ADMISSION_RSS_UNITS_PER_MIB",
    "ewma_alpha": "CODECELL_ADMISSION_EWMA_ALPHA",
    "max_provision": "CODECELL_ADMISSION_MAX_PROVISION",
}
_INT_FIELDS = frozenset({"max_concurrent", "max_queued", "max_provision"})
_POSITIVE_INT_FIELDS = frozenset({"max_concurrent", "max_provision"})
_POSITIVE_FLOAT_FIELDS = frozenset({"capacity_units", "ewma_alpha"})
_ZERO_ALLOWED_FLOAT_FIELDS = _CONFIG_FIELD_NAMES - _INT_FIELDS - _POSITIVE_FLOAT_FIELDS
_FLOAT_UPPER = {
    "wait_timeout": 86_400.0,
    "ewma_alpha": 1.0,
}

_CONFIG_LOCK = threading.Lock()
_CONFIG: AdmissionConfig | None = None
_GATE: _AdmissionGate | None = None
_MEASUREMENT_HOOK: Callable[[MeasurementContext], ExecutionMeasurement] | None = None
_CLOCK: Callable[[], float] = time.monotonic


class AdmissionRejected(RuntimeError):
    """An execution or provisioning request was refused by admission control.

    Attributes:
        reason: Short machine-readable reason: ``"budget"``,
            ``"concurrency"``, ``"capacity"``, ``"queue_full"``, ``"timeout"``,
            or ``"provisioning"``.
        estimated_units: Estimated capacity units for the rejected execution,
            or ``0.0`` for provisioning rejections.
    """

    def __init__(
        self,
        message: str,
        *,
        reason: str,
        estimated_units: float = 0.0,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.estimated_units = estimated_units


@dataclass(frozen=True)
class ExecutionMeasurement:
    """Measured resource use of one completed execution (best effort)."""

    wall_seconds: float = 0.0
    cpu_seconds: float = 0.0
    max_rss_bytes: int = 0


@dataclass(frozen=True)
class MeasurementContext:
    """Context passed to the injectable measurement hook."""

    runtime: str
    workload: str
    payload_units: float
    reserved_units: float
    wall_seconds: float
    timeout: float | None


def _env_text(env: Mapping[str, str], name: str) -> str | None:
    raw = env.get(name)
    if raw is None:
        return None
    text = raw.strip()
    return text or None


def _parse_env_int(name: str, text: str) -> int:
    if not (text.isascii() and text.isdecimal()) or len(text) > _MAX_ENV_INT_DIGITS:
        raise ValueError(f"{name} must be a non-negative integer of plain digits, got {text!r}")
    return int(text)


def _parse_env_float(name: str, text: str) -> float:
    if not text.isascii() or "_" in text:
        raise ValueError(f"{name} must be a non-negative number, got {text!r}")
    try:
        value = float(text)
    except (ValueError, OverflowError) as exc:
        raise ValueError(f"{name} must be a non-negative number, got {text!r}") from exc
    if not math.isfinite(value):
        raise ValueError(f"{name} must be finite, got {text!r}")
    return value


def _coerce_int_value(value: object, name: str, env_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} ({env_name}) must be an integer, got {value!r}")
    return value


def _coerce_float_value(value: object, name: str, env_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} ({env_name}) must be a number, got {value!r}")
    try:
        number = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} ({env_name}) is too large: {value!r}") from exc
    if not math.isfinite(number):
        raise ValueError(f"{name} ({env_name}) must be finite, got {value!r}")
    return number


def _validate_field(name: str, value: object) -> object:
    env_name = _ENV_NAMES[name]
    if name in _INT_FIELDS:
        number = _coerce_int_value(value, name, env_name)
        if number < 0 or number > _MAX_INT:
            raise ValueError(
                f"{name} ({env_name}) must be between 0 and {_MAX_INT}, got {value!r}"
            )
        if name in _POSITIVE_INT_FIELDS and number <= 0:
            raise ValueError(f"{name} ({env_name}) must be a positive integer, got {value!r}")
        return number
    number_f = _coerce_float_value(value, name, env_name)
    if number_f < 0 or number_f > _FLOAT_UPPER.get(name, _MAX_FLOAT):
        upper = _FLOAT_UPPER.get(name, _MAX_FLOAT)
        raise ValueError(f"{name} ({env_name}) must be between 0 and {upper}, got {value!r}")
    if name in _POSITIVE_FLOAT_FIELDS and number_f <= 0:
        raise ValueError(f"{name} ({env_name}) must be > 0, got {value!r}")
    return number_f


def _load_config(overrides: dict[str, object]) -> AdmissionConfig:
    env = dict(os.environ)
    unknown = set(overrides) - _CONFIG_FIELD_NAMES
    if unknown:
        raise ValueError(f"unknown admission override(s): {', '.join(sorted(unknown))}")
    defaults = AdmissionConfig()
    values: dict[str, object] = {}
    for name in _CONFIG_FIELD_NAMES:
        env_name = _ENV_NAMES[name]
        if name in overrides:
            raw = overrides[name]
            if raw is None:
                raw = getattr(defaults, name)
        else:
            text = _env_text(env, env_name)
            if text is None:
                raw = getattr(defaults, name)
            elif name in _INT_FIELDS:
                raw = _parse_env_int(env_name, text)
            else:
                raw = _parse_env_float(env_name, text)
        values[name] = _validate_field(name, raw)
    return AdmissionConfig(**values)  # ty: ignore[invalid-argument-type]


def configure_admission(**overrides: object) -> AdmissionConfig:
    """Configure admission control once for this process.

    Args:
        **overrides: :class:`AdmissionConfig` field values.  Explicit values
            win over ``CODECELL_*`` environment variables; an explicit
            ``None`` means the built-in default for that field.

    Returns:
        The sealed, validated :class:`AdmissionConfig`.

    Raises:
        ConfigurationSealedError: On a second call in the same process.
        ValueError: On an unknown key, invalid type, or out-of-range value.
    """
    global _CONFIG
    with _CONFIG_LOCK:
        if _CONFIG is not None:
            raise ConfigurationSealedError(
                "admission configuration is already set in this process; "
                "configure_admission() may be called only once"
            )
        config = _load_config(overrides)
        _CONFIG = config
        return config


def get_admission_config() -> AdmissionConfig:
    """Return the sealed admission configuration, loading defaults once."""
    global _CONFIG
    with _CONFIG_LOCK:
        if _CONFIG is None:
            _CONFIG = _load_config({})
        return _CONFIG


def _get_gate() -> _AdmissionGate:
    global _CONFIG, _GATE
    with _CONFIG_LOCK:
        if _CONFIG is None:
            _CONFIG = _load_config({})
        config = _CONFIG
        if _GATE is None or _GATE.config is not config:
            _GATE = _AdmissionGate(config)
        return _GATE


def _reset_for_tests() -> None:
    """Clear sealed config, gate state, hook, and clock (tests only)."""
    global _CONFIG, _GATE, _MEASUREMENT_HOOK, _CLOCK
    with _CONFIG_LOCK:
        _CONFIG = None
        _GATE = None
    _MEASUREMENT_HOOK = None
    _CLOCK = time.monotonic


def _set_measurement_hook_for_tests(
    hook: Callable[[MeasurementContext], ExecutionMeasurement] | None,
) -> None:
    """Install a deterministic measurement hook (tests only)."""
    global _MEASUREMENT_HOOK
    _MEASUREMENT_HOOK = hook


def _set_clock_for_tests(clock: Callable[[], float] | None) -> None:
    """Install a deterministic clock for admission deadlines (tests only)."""
    global _CLOCK
    _CLOCK = time.monotonic if clock is None else clock


def _kib(value: int) -> int:
    return math.ceil(value / 1024) if value > 0 else 0


def _payload_units(
    config: AdmissionConfig,
    *,
    code: str,
    stdin_bytes: bytes | None,
    dependency_count: int,
    timeout: float | None,
) -> float:
    code_len = len(code.encode("utf-8", "replace")) if isinstance(code, str) else 0
    code_units = _kib(code_len) * config.code_units_per_kib
    stdin_len = len(stdin_bytes) if stdin_bytes is not None else 0
    stdin_units = _kib(stdin_len) * config.stdin_units_per_kib
    dep_units = max(0, dependency_count) * config.dependency_units_per_package
    timeout_units = 0.0
    if (
        isinstance(timeout, (int, float))
        and not isinstance(timeout, bool)
        and math.isfinite(timeout)
        and timeout > 0
    ):
        timeout_units = timeout * config.timeout_units_per_second
    total = config.base_units + code_units + stdin_units + dep_units + timeout_units
    return total if math.isfinite(total) and total > 0 else 0.0


class _AdmissionGate:
    """Thread-safe process-wide execution and provisioning admission gate."""

    def __init__(self, config: AdmissionConfig) -> None:
        self.config = config
        self._cond = threading.Condition(threading.Lock())
        self._prov_cond = threading.Condition(threading.Lock())
        self._active = 0
        self._queued = 0
        self._reserved = 0.0
        self._provisioning = 0
        self._factors: dict[str, float] = {name: 1.0 for name in _WORKLOADS}
        self._completed = 0
        self._consumed = 0.0
        self._refunded = 0.0

    def release_reservation(
        self,
        reservation: AdmissionReservation,
        actual_units: float | None,
    ) -> None:
        with self._cond:
            self._reserved = max(0.0, self._reserved - reservation.reserved_units)
            self._active = max(0, self._active - 1)
            if actual_units is not None and math.isfinite(actual_units) and actual_units >= 0:
                payload = reservation.payload_units
                observed = actual_units / payload if payload > 0 else 1.0
                observed = min(max(observed, _MIN_FACTOR), _MAX_FACTOR)
                alpha = self.config.ewma_alpha
                old = self._factors[reservation.workload]
                self._factors[reservation.workload] = (1.0 - alpha) * old + alpha * observed
                self._consumed += actual_units
                self._refunded += max(0.0, reservation.reserved_units - actual_units)
            self._completed += 1
            self._cond.notify_all()

    def acquire(
        self, payload_units: float, workload: str, timeout: float | None
    ) -> AdmissionReservation:
        config = self.config
        with self._cond:
            factor = self._factors[workload]
            estimate = payload_units * factor
            if not math.isfinite(estimate) or estimate < 0:
                estimate = payload_units
            if estimate > config.capacity_units:
                raise AdmissionRejected(
                    f"estimated {estimate:g} capacity units exceeds capacity "
                    f"{config.capacity_units:g}",
                    reason="budget",
                    estimated_units=estimate,
                )
            deadline = _CLOCK() + config.wait_timeout
            while True:
                slot_available = self._active < config.max_concurrent
                capacity_available = self._reserved + estimate <= config.capacity_units + 1e-9
                if slot_available and capacity_available:
                    self._active += 1
                    self._reserved += estimate
                    return AdmissionReservation(
                        gate=self,
                        reserved_units=estimate,
                        payload_units=payload_units,
                        workload=workload,
                        timeout=timeout,
                        started=_CLOCK(),
                        rusage_before=_sample_children_usage(),
                    )
                slot_blocked = not slot_available
                if config.wait_timeout <= 0 or config.max_queued <= 0:
                    reason = "concurrency" if slot_blocked else "capacity"
                    raise AdmissionRejected(
                        "no admission slot available "
                        f"(active={self._active}/{config.max_concurrent}, "
                        f"reserved={self._reserved:g}, "
                        f"estimate={estimate:g}/{config.capacity_units:g})",
                        reason=reason,
                        estimated_units=estimate,
                    )
                remaining = deadline - _CLOCK()
                if remaining <= 0:
                    raise AdmissionRejected(
                        f"admission wait timed out after {config.wait_timeout:g}s",
                        reason="timeout",
                        estimated_units=estimate,
                    )
                if self._queued >= config.max_queued:
                    raise AdmissionRejected(
                        f"admission queue is full ({config.max_queued} waiting)",
                        reason="queue_full",
                        estimated_units=estimate,
                    )
                self._queued += 1
                try:
                    self._cond.wait(timeout=remaining)
                finally:
                    self._queued -= 1

    def acquire_provisioning(self) -> ProvisioningPermit:
        config = self.config
        deadline = _CLOCK() + config.wait_timeout
        with self._prov_cond:
            while self._provisioning >= config.max_provision:
                if config.wait_timeout <= 0:
                    raise AdmissionRejected(
                        f"dependency provisioning limit {config.max_provision} is in use",
                        reason="provisioning",
                    )
                remaining = deadline - _CLOCK()
                if remaining <= 0:
                    raise AdmissionRejected(
                        f"dependency provisioning wait timed out after {config.wait_timeout:g}s",
                        reason="provisioning",
                    )
                self._prov_cond.wait(timeout=remaining)
            self._provisioning += 1
            return ProvisioningPermit(self)


class AdmissionReservation:
    """An admitted execution's reservation; release in a ``finally`` block."""

    def __init__(
        self,
        *,
        gate: _AdmissionGate,
        reserved_units: float,
        payload_units: float,
        workload: str,
        timeout: float | None,
        started: float,
        rusage_before: tuple[float, int] | None,
    ) -> None:
        self._gate = gate
        self.reserved_units = reserved_units
        self.payload_units = payload_units
        self.workload = workload
        self._timeout = timeout
        self._started = started
        self._rusage_before = rusage_before
        self._released = False

    def __enter__(self) -> AdmissionReservation:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.release()

    def release(self, *, runtime: str = "runtime") -> None:
        """Release the slot and capacity, feeding measurement into the EWMA.

        Idempotent.  Measurement failures are swallowed so they never change
        the outcome of ``execute()``.
        """
        if self._released:
            return
        self._released = True
        try:
            wall_seconds = max(0.0, _CLOCK() - self._started)
        except BaseException:
            wall_seconds = 0.0
        measurement: ExecutionMeasurement | None = None
        hook = _MEASUREMENT_HOOK
        ctx = MeasurementContext(
            runtime=runtime,
            workload=self.workload,
            payload_units=self.payload_units,
            reserved_units=self.reserved_units,
            wall_seconds=wall_seconds,
            timeout=self._timeout,
        )
        try:
            if hook is not None:
                measurement = hook(ctx)
            else:
                measurement = _default_measurement(ctx, self._rusage_before)
        except BaseException:
            measurement = ExecutionMeasurement(wall_seconds=wall_seconds)
        if not isinstance(measurement, ExecutionMeasurement):
            measurement = ExecutionMeasurement(wall_seconds=wall_seconds)
        actual = _actual_units(self._gate.config, measurement)
        with contextlib.suppress(BaseException):
            self._gate.release_reservation(self, actual)


class ProvisioningPermit:
    """A permit to run one dependency provisioning operation."""

    def __init__(self, gate: _AdmissionGate) -> None:
        self._gate = gate
        self._released = False

    def __enter__(self) -> ProvisioningPermit:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.release()

    def release(self) -> None:
        if self._released:
            return
        self._released = True
        gate = self._gate
        with gate._prov_cond:
            gate._provisioning = max(0, gate._provisioning - 1)
            gate._prov_cond.notify_all()


def acquire_execution(
    *,
    code: str,
    stdin_bytes: bytes | None = None,
    dependency_count: int = 0,
    timeout: float | None = None,
) -> AdmissionReservation:
    """Estimate payload cost and admit one execution, or raise AdmissionRejected."""
    gate = _get_gate()
    payload = _payload_units(
        gate.config,
        code=code,
        stdin_bytes=stdin_bytes,
        dependency_count=dependency_count,
        timeout=timeout,
    )
    workload = "dependencies" if dependency_count > 0 else "plain"
    return gate.acquire(payload, workload, timeout)


def acquire_provisioning() -> ProvisioningPermit:
    """Acquire a dependency provisioning permit, bounded by ``wait_timeout``."""
    return _get_gate().acquire_provisioning()


def _actual_units(config: AdmissionConfig, measurement: ExecutionMeasurement) -> float:
    wall = measurement.wall_seconds
    cpu = measurement.cpu_seconds
    rss = measurement.max_rss_bytes
    wall = wall if isinstance(wall, (int, float)) and math.isfinite(wall) and wall >= 0 else 0.0
    cpu = cpu if isinstance(cpu, (int, float)) and math.isfinite(cpu) and cpu >= 0 else 0.0
    rss = rss if isinstance(rss, (int, float)) and math.isfinite(rss) and rss >= 0 else 0
    total = (
        config.base_units
        + wall * config.wall_units_per_second
        + cpu * config.cpu_units_per_second
        + (rss / (1024 * 1024)) * config.rss_units_per_mib
    )
    return total if math.isfinite(total) and total >= 0 else config.base_units


def _sample_children_usage() -> tuple[float, int] | None:
    """Best-effort process-wide child CPU seconds and peak RSS bytes.

    ``RUSAGE_CHILDREN`` covers all reaped children of the process, so with
    overlapping executions the delta is attributed to whichever execution
    finishes first.  This is an advisory estimate, not a per-child counter.
    """
    try:
        import resource
    except ImportError:
        return None
    try:
        usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    except Exception:
        return None
    cpu = float(usage.ru_utime + usage.ru_stime)
    rss = int(usage.ru_maxrss)
    if not sys.platform.startswith("darwin"):
        rss *= 1024
    return cpu, rss if rss >= 0 else 0


def _default_measurement(
    ctx: MeasurementContext,
    before: tuple[float, int] | None,
) -> ExecutionMeasurement:
    after = _sample_children_usage()
    cpu = 0.0
    rss = 0
    if before is not None and after is not None:
        cpu = max(0.0, after[0] - before[0])
        rss = max(0, after[1] - before[1])
    return ExecutionMeasurement(
        wall_seconds=ctx.wall_seconds,
        cpu_seconds=cpu,
        max_rss_bytes=rss,
    )


def _snapshot_for_tests() -> dict[str, object]:
    """Return gate counters and EWMA factors for assertions (tests only)."""
    gate = _GATE
    if gate is None:
        return {
            "active": 0,
            "queued": 0,
            "reserved": 0.0,
            "provisioning": 0,
            "factors": {name: 1.0 for name in _WORKLOADS},
            "completed": 0,
            "consumed": 0.0,
            "refunded": 0.0,
        }
    with gate._cond:
        return {
            "active": gate._active,
            "queued": gate._queued,
            "reserved": gate._reserved,
            "provisioning": gate._provisioning,
            "factors": dict(gate._factors),
            "completed": gate._completed,
            "consumed": gate._consumed,
            "refunded": gate._refunded,
        }
