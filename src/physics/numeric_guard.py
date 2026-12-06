"""Finite-state guards and cycle-boundary diagnostics for physics solvers.

The monitor observes solver telemetry. It does not change equations, reset
counters, or silently repair state. Non-finite values must be quarantined by
the caller before the next integration step is committed.
"""
from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass
import math
from statistics import median
from typing import Mapping


class NumericStateError(ValueError):
    """A solver state contains a non-finite or invalid numeric value."""


def nonfinite_fields(values: Mapping[str, object]) -> tuple[str, ...]:
    if not isinstance(values, Mapping) or not values:
        raise NumericStateError("numeric_state_mapping_required")

    invalid = []
    for name, value in values.items():
        if not isinstance(name, str) or not name:
            raise NumericStateError("numeric_state_field_name_invalid")
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            invalid.append(name)
            continue
        try:
            finite = math.isfinite(float(value))
        except (OverflowError, TypeError, ValueError):
            finite = False
        if not finite:
            invalid.append(name)

    return tuple(sorted(invalid))


def require_finite_state(values: Mapping[str, object]) -> dict[str, float]:
    """Normalize finite solver values or raise before a state commit."""
    invalid = nonfinite_fields(values)
    if invalid:
        raise NumericStateError(
            "non_finite_solver_state:" + ",".join(invalid)
        )
    return {name: float(value) for name, value in values.items()}


@dataclass(frozen=True)
class NumericCycleReceipt:
    computation: int
    reset_count: int
    reset_delta: int
    expected_reset_boundary: bool
    unexpected_reset: bool
    nonfinite_fields: tuple[str, ...]
    reynolds_jump_ratio: float | None
    reynolds_spike: bool
    health: str
    recommended_action: str

    def to_dict(self) -> dict:
        result = asdict(self)
        result["nonfinite_fields"] = list(self.nonfinite_fields)
        return result


class NumericCycleMonitor:
    """Detect non-finite state, reset cadence, and Reynolds-number jumps.

    reset_phase=1 models a reset logged on the first computation after each
    completed cycle: 401, 801, and so on for a 400-step cycle.
    """

    def __init__(
        self,
        *,
        cycle_length: int = 400,
        reset_phase: int = 1,
        reynolds_key: str = "Re",
        reynolds_spike_ratio: float = 10.0,
        baseline_window: int = 32,
    ) -> None:
        if (
            isinstance(cycle_length, bool)
            or not isinstance(cycle_length, int)
            or cycle_length < 1
        ):
            raise ValueError("cycle_length_invalid")
        if (
            isinstance(reset_phase, bool)
            or not isinstance(reset_phase, int)
            or not 0 <= reset_phase < cycle_length
        ):
            raise ValueError("reset_phase_invalid")
        if (
            isinstance(reynolds_spike_ratio, bool)
            or not isinstance(reynolds_spike_ratio, (int, float))
            or not math.isfinite(reynolds_spike_ratio)
            or reynolds_spike_ratio <= 1
        ):
            raise ValueError("reynolds_spike_ratio_invalid")
        if (
            isinstance(baseline_window, bool)
            or not isinstance(baseline_window, int)
            or baseline_window < 1
        ):
            raise ValueError("baseline_window_invalid")
        if not isinstance(reynolds_key, str) or not reynolds_key:
            raise ValueError("reynolds_key_invalid")

        self.cycle_length = cycle_length
        self.reset_phase = reset_phase
        self.reynolds_key = reynolds_key
        self.reynolds_spike_ratio = float(reynolds_spike_ratio)
        self.history: deque[float] = deque(maxlen=baseline_window)
        self.last_computation: int | None = None
        self.last_reset_count: int | None = None

    def observe(
        self,
        computation: int,
        reset_count: int,
        values: Mapping[str, object],
    ) -> NumericCycleReceipt:
        for name, value in (
            ("computation", computation),
            ("reset_count", reset_count),
        ):
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or value < 0
            ):
                raise NumericStateError(
                    f"{name}_must_be_nonnegative_integer"
                )

        if (
            self.last_computation is not None
            and computation <= self.last_computation
        ):
            raise NumericStateError(
                "computation_counter_not_strictly_increasing"
            )
        if (
            self.last_reset_count is not None
            and reset_count < self.last_reset_count
        ):
            raise NumericStateError("reset_counter_decreased")

        invalid = nonfinite_fields(values)
        reset_delta = (
            0
            if self.last_reset_count is None
            else reset_count - self.last_reset_count
        )
        expected_boundary = (
            computation >= self.reset_phase
            and (computation - self.reset_phase) % self.cycle_length == 0
        )
        unexpected_reset = reset_delta > 0 and (
            not expected_boundary or reset_delta != 1
        )

        reynolds_ratio = None
        reynolds_spike = False
        raw_reynolds = values.get(self.reynolds_key)
        if (
            not isinstance(raw_reynolds, bool)
            and isinstance(raw_reynolds, (int, float))
            and math.isfinite(float(raw_reynolds))
        ):
            current = abs(float(raw_reynolds))
            if self.history:
                baseline = median(self.history)
                reynolds_ratio = current / max(abs(baseline), 1e-12)
                reynolds_spike = (
                    reynolds_ratio >= self.reynolds_spike_ratio
                )
            if current > 0:
                self.history.append(current)

        if invalid:
            health = "RED"
            action = "QUARANTINE_CYCLE_DO_NOT_COMMIT_STATE"
        elif unexpected_reset:
            health = "RED"
            action = "HALT_AND_INSPECT_RESET_SEQUENCE"
        elif reynolds_spike:
            health = "YELLOW"
            action = "PAUSE_AND_INSPECT_REYNOLDS_TRANSIENT"
        else:
            health = "GREEN"
            action = "CONTINUE_WITH_NEXT_GUARDED_STEP"

        self.last_computation = computation
        self.last_reset_count = reset_count
        return NumericCycleReceipt(
            computation=computation,
            reset_count=reset_count,
            reset_delta=reset_delta,
            expected_reset_boundary=expected_boundary,
            unexpected_reset=unexpected_reset,
            nonfinite_fields=invalid,
            reynolds_jump_ratio=reynolds_ratio,
            reynolds_spike=reynolds_spike,
            health=health,
            recommended_action=action,
        )
