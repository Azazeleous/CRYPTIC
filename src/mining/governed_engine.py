"""Thermal-admission wrapper for the canonical UnifiedMiningEngine.

Power telemetry is sampled before each mining request. This wrapper does not
claim continuous in-run power enforcement; a runtime actuator is a separate
integration gate. If a ledger sink is supplied, admission evidence is included
in the same append event as the mining receipt.
"""
from __future__ import annotations

from contextvars import ContextVar
from dataclasses import replace
from typing import Any, Callable, Mapping

from src.mining.thermal_governor import PowerSample, ThermalGovernor
from src.mining.unified_engine import MiningEngineError, UnifiedMiningEngine


class GovernedMiningEngine:
    def __init__(
        self,
        power_sample_provider: Callable[[], PowerSample],
        *,
        max_power_watts: float,
        dual_step_size: float = 0.01,
        initial_multiplier: float = 0.0,
        max_sample_age_seconds: float = 2.0,
        ledger_append: Callable[[str, Mapping[str, Any]], Mapping[str, Any]] | None = None,
    ) -> None:
        if not callable(power_sample_provider):
            raise MiningEngineError("power_sample_provider_must_be_callable")
        if ledger_append is not None and not callable(ledger_append):
            raise MiningEngineError("ledger_append_must_be_callable")
        self.governor = ThermalGovernor(
            max_power_watts,
            dual_step_size=dual_step_size,
            initial_multiplier=initial_multiplier,
            max_sample_age_seconds=max_sample_age_seconds,
        )
        self._power_sample_provider = power_sample_provider
        self._ledger_append = ledger_append
        self._active_admission: ContextVar[dict | None] = ContextVar(
            "cryptic_active_thermal_admission", default=None
        )
        self._engine = UnifiedMiningEngine(
            ledger_append=self._append_with_admission if ledger_append is not None else None
        )

    @staticmethod
    def profiles() -> tuple[str, ...]:
        return UnifiedMiningEngine.profiles()

    def _append_with_admission(self, event_type: str, payload: Mapping[str, Any]) -> Mapping[str, Any]:
        if self._ledger_append is None:
            raise MiningEngineError("thermal_ledger_not_configured")
        enriched = dict(payload)
        enriched["thermal_admission"] = self._active_admission.get()
        return self._ledger_append(event_type, enriched)

    def _record_denial(self, decision: dict, profile_id: str) -> None:
        if self._ledger_append is None:
            return
        result = self._ledger_append("mining.admission_denied", {
            "schema": "CRYPTIC-MINING-ADMISSION/1",
            "profile_id": profile_id,
            "decision": decision,
        })
        if (not isinstance(result, Mapping)
                or not isinstance(result.get("record_hash"), str)
                or len(result["record_hash"]) != 64):
            raise MiningEngineError("thermal_denial_receipt_unconfirmed")

    def mine(self, profile_id: str, **kwargs: Any):
        try:
            sample = self._power_sample_provider()
            decision = self.governor.evaluate(sample)
        except Exception as exc:
            raise MiningEngineError("thermal_power_sample_unavailable_or_invalid") from exc

        evidence = decision.to_dict()
        if not decision.admitted:
            self._record_denial(evidence, profile_id)
            raise MiningEngineError(f"thermal_admission_denied:{decision.reason}")

        token = self._active_admission.set(evidence)
        try:
            receipt = self._engine.mine(profile_id, **kwargs)
        finally:
            self._active_admission.reset(token)

        metrics = dict(receipt.metrics)
        metrics["thermal_admission"] = evidence
        metrics["thermal_control_scope"] = "preflight_only"
        return replace(receipt, metrics=metrics)
