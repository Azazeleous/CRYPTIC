"""Measured-power admission and constrained-Q update primitives.

This module never invents telemetry. Callers must inject a fresh power sample
from an identified sensor. The dual multiplier is updated once per admitted
or rejected mining episode; this is a preflight gate, not an in-run actuator.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import math
import time


@dataclass(frozen=True)
class PowerSample:
    watts: float
    source: str
    observed_monotonic: float
    uncertainty_watts: float = 0.0


@dataclass(frozen=True)
class PowerDecision:
    admitted: bool
    reason: str
    measured_watts: float
    uncertainty_watts: float
    upper_bound_watts: float
    max_power_watts: float
    multiplier_before: float
    multiplier_after: float
    sample_age_seconds: float | None
    sample_source: str

    def to_dict(self) -> dict:
        return asdict(self)


class ThermalGovernor:
    """Projected dual-ascent controller for a measured power constraint."""

    def __init__(
        self,
        max_power_watts: float,
        *,
        dual_step_size: float = 0.01,
        initial_multiplier: float = 0.0,
        max_sample_age_seconds: float = 2.0,
    ) -> None:
        values = (max_power_watts, dual_step_size, initial_multiplier, max_sample_age_seconds)
        if any(isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) for v in values):
            raise ValueError("governor parameters must be finite numbers")
        if max_power_watts <= 0 or dual_step_size <= 0 or initial_multiplier < 0 or max_sample_age_seconds <= 0:
            raise ValueError("invalid governor parameter bounds")
        self.max_power_watts = float(max_power_watts)
        self.dual_step_size = float(dual_step_size)
        self.multiplier = float(initial_multiplier)
        self.max_sample_age_seconds = float(max_sample_age_seconds)

    @staticmethod
    def _nonnegative_finite(value: object, name: str) -> float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{name} must be a number")
        result = float(value)
        if not math.isfinite(result) or result < 0:
            raise ValueError(f"{name} must be finite and non-negative")
        return result

    def evaluate(self, sample: PowerSample, *, now_monotonic: float | None = None) -> PowerDecision:
        if not isinstance(sample, PowerSample):
            raise TypeError("sample must be a PowerSample")
        watts = self._nonnegative_finite(sample.watts, "watts")
        uncertainty = self._nonnegative_finite(sample.uncertainty_watts, "uncertainty_watts")
        observed = self._nonnegative_finite(sample.observed_monotonic, "observed_monotonic")
        if not isinstance(sample.source, str) or not sample.source.strip():
            raise ValueError("sample source must be identified")
        now = time.monotonic() if now_monotonic is None else self._nonnegative_finite(now_monotonic, "now_monotonic")
        age = now - observed
        upper = watts + uncertainty
        before = self.multiplier

        if age < 0:
            return PowerDecision(False, "sample_from_future", watts, uncertainty, upper,
                                 self.max_power_watts, before, before, age, sample.source)
        if age > self.max_sample_age_seconds:
            return PowerDecision(False, "stale_power_sample", watts, uncertainty, upper,
                                 self.max_power_watts, before, before, age, sample.source)

        # Projected dual ascent: lambda <- max(0, lambda + alpha*(P-Pmax)).
        after = max(0.0, before + self.dual_step_size * (upper - self.max_power_watts))
        self.multiplier = after
        admitted = upper <= self.max_power_watts
        return PowerDecision(
            admitted,
            "within_power_ceiling" if admitted else "power_ceiling_exceeded",
            watts, uncertainty, upper, self.max_power_watts,
            before, after, age, sample.source,
        )


def q_learning_update(
    current_q: float,
    task_reward: float,
    measured_power_watts: float,
    multiplier: float,
    next_max_q: float,
    learning_rate: float,
    discount: float,
) -> float:
    """One constrained Q-learning update using measured power in watts."""
    values = (current_q, task_reward, measured_power_watts, multiplier,
              next_max_q, learning_rate, discount)
    if any(isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) for v in values):
        raise ValueError("Q-learning values must be finite numbers")
    if measured_power_watts < 0 or multiplier < 0:
        raise ValueError("power and multiplier must be non-negative")
    if not 0 < learning_rate <= 1 or not 0 <= discount < 1:
        raise ValueError("learning_rate must be in (0,1] and discount in [0,1)")
    net_reward = task_reward - multiplier * measured_power_watts
    target = net_reward + discount * next_max_q
    return current_q + learning_rate * (target - current_q)
