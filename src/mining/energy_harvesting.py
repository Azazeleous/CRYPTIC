"""Measured-telemetry adapter for stationary perpetual energy scheduling.

The policy is advisory: it selects a predeclared resource profile from a
stationary discounted empirical MDP. It does not drive RF hardware, fabricate
sensor readings, or claim continuous-time HJB/optimal-stopping coverage.
"""
from __future__ import annotations

import math
from dataclasses import asdict, dataclass
from typing import Iterable, Mapping

from src.mining.thermodynamic_controller import (
    EmpiricalBellmanController,
    TransitionSample,
)


class EnergyPolicyError(ValueError):
    """Invalid telemetry, policy sample, or action profile."""


def _finite_nonnegative(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        raise EnergyPolicyError(f"{name}_must_be_finite_nonnegative")
    return float(value)


@dataclass(frozen=True)
class RFPowerTelemetry:
    source_id: str
    captured_at_ns: int
    battery_energy_j: float
    battery_capacity_j: float
    harvested_power_w: float
    p_out_w: float
    f_out_hz: float | None
    queue_bytes: int
    channel_quality: float

    def __post_init__(self) -> None:
        if not isinstance(self.source_id, str) or not self.source_id.strip():
            raise EnergyPolicyError("source_id_required")
        if isinstance(self.captured_at_ns, bool) or not isinstance(self.captured_at_ns, int) or self.captured_at_ns <= 0:
            raise EnergyPolicyError("captured_at_ns_must_be_positive_integer")
        energy = _finite_nonnegative("battery_energy_j", self.battery_energy_j)
        capacity = _finite_nonnegative("battery_capacity_j", self.battery_capacity_j)
        if capacity <= 0 or energy > capacity:
            raise EnergyPolicyError("battery_energy_outside_capacity")
        _finite_nonnegative("harvested_power_w", self.harvested_power_w)
        _finite_nonnegative("p_out_w", self.p_out_w)
        if self.f_out_hz is not None:
            frequency = _finite_nonnegative("f_out_hz", self.f_out_hz)
            if frequency <= 0:
                raise EnergyPolicyError("f_out_hz_must_be_positive_or_none")
        if isinstance(self.queue_bytes, bool) or not isinstance(self.queue_bytes, int) or self.queue_bytes < 0:
            raise EnergyPolicyError("queue_bytes_must_be_nonnegative_integer")
        quality = _finite_nonnegative("channel_quality", self.channel_quality)
        if quality > 1:
            raise EnergyPolicyError("channel_quality_must_be_in_[0,1]")

    def state_key(self, power_quantum_w: float = 0.1) -> str:
        quantum = _finite_nonnegative("power_quantum_w", power_quantum_w)
        if quantum <= 0:
            raise EnergyPolicyError("power_quantum_w_must_be_positive")
        battery_fraction = self.battery_energy_j / self.battery_capacity_j
        battery_bin = min(9, int(battery_fraction * 10))
        queue_bin = 0 if self.queue_bytes == 0 else (
            1 if self.queue_bytes <= 65536 else
            2 if self.queue_bytes <= 1048576 else 3
        )
        channel_bin = min(4, int(self.channel_quality * 5))
        harvest_bin = int(round(self.harvested_power_w / quantum))
        output_bin = int(round(self.p_out_w / quantum))
        frequency_bin = -1 if self.f_out_hz is None else int(self.f_out_hz // 1_000_000)
        return (
            f"battery={battery_bin}|queue={queue_bin}|channel={channel_bin}"
            f"|harvest={harvest_bin}|Pout={output_bin}|fout_MHz={frequency_bin}"
        )


@dataclass(frozen=True)
class EnergyActionProfile:
    tx_power_setpoint_w: float
    worker_count: int
    chunk_bytes: int

    def __post_init__(self) -> None:
        _finite_nonnegative("tx_power_setpoint_w", self.tx_power_setpoint_w)
        if isinstance(self.worker_count, bool) or not isinstance(self.worker_count, int) or self.worker_count < 1:
            raise EnergyPolicyError("worker_count_must_be_positive_integer")
        if isinstance(self.chunk_bytes, bool) or not isinstance(self.chunk_bytes, int) or self.chunk_bytes < 1:
            raise EnergyPolicyError("chunk_bytes_must_be_positive_integer")


class PerpetualEnergyScheduler:
    """Stationary empirical Bellman policy over measured, discretized node state."""

    def __init__(
        self,
        samples: Iterable[TransitionSample],
        profiles: Mapping[str, EnergyActionProfile],
        *,
        gamma: float = 0.99,
        dissipation_price: float = 0.0,
        power_quantum_w: float = 0.1,
    ) -> None:
        self.controller = EmpiricalBellmanController(
            samples, gamma=gamma, dissipation_price=dissipation_price
        )
        self.power_quantum_w = _finite_nonnegative("power_quantum_w", power_quantum_w)
        if self.power_quantum_w <= 0:
            raise EnergyPolicyError("power_quantum_w_must_be_positive")
        self.profiles = dict(profiles)
        actions = {action for available in self.controller.actions.values() for action in available}
        if actions - self.profiles.keys():
            raise EnergyPolicyError("action_profile_missing_for_empirical_action")

    def decide(self, telemetry: RFPowerTelemetry) -> dict[str, object]:
        if not isinstance(telemetry, RFPowerTelemetry):
            raise EnergyPolicyError("rf_power_telemetry_required")
        decision = self.controller.decide(telemetry.state_key(self.power_quantum_w))
        profile = self.profiles[decision.action]
        return {
            "schema": "CRYPTIC-PERPETUAL-ENERGY-DECISION/1",
            "policy_schema": decision.policy_schema,
            "state": decision.state,
            "action": decision.action,
            "value": decision.value,
            "q_value": decision.q_value,
            "model_sha256": decision.model_sha256,
            "sample_count": decision.sample_count,
            "gamma": self.controller.gamma,
            "selected_profile": asdict(profile),
            "measured_telemetry": {
                "source_id": telemetry.source_id,
                "captured_at_ns": telemetry.captured_at_ns,
                "battery_energy_j": telemetry.battery_energy_j,
                "battery_capacity_j": telemetry.battery_capacity_j,
                "harvested_power_w": telemetry.harvested_power_w,
                "P_out_w": telemetry.p_out_w,
                "f_out_hz": telemetry.f_out_hz,
                "queue_bytes": telemetry.queue_bytes,
                "channel_quality": telemetry.channel_quality,
            },
            "control_boundary": "advisory_profile_only_hardware_actuation_not_performed",
        }
    