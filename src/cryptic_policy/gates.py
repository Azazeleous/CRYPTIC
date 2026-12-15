"""Action-specific CCPP gates for orchestrators and downstream data systems."""
from __future__ import annotations

from typing import Any, Callable, Mapping

from src.cryptic_policy.policy import CCPPError


class CCPPActionGate:
    """Bind a fresh verified receipt to one action and one exact resource."""

    EVENT_SCHEMA = "CRYPTIC-CCPP-ACTION-ADMISSION/1"
    ACTION = "ccpp.action.admit"
    PURPOSE = "ccpp-action-admission"

    def __init__(self, receipt_verifier: Callable[[Mapping[str, Any]], Mapping[str, Any]]):
        if not callable(receipt_verifier):
            raise CCPPError("action_gate_receipt_verifier_required")
        self.receipt_verifier = receipt_verifier

    def admit(self, resource: str, receipt_reference: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(resource, str) or not resource.strip() or len(resource) > 512:
            raise CCPPError("action_gate_resource_invalid")
        if not isinstance(receipt_reference, Mapping):
            raise CCPPError("action_gate_receipt_required")
        try:
            result = self.receipt_verifier(receipt_reference)
        except Exception as exc:
            raise CCPPError("action_gate_receipt_verification_failed") from exc
        event = result.get("event") if isinstance(result, Mapping) else None
        if (not isinstance(result, Mapping) or result.get("valid") is not True
                or result.get("record_hash") != receipt_reference.get("record_hash")
                or not isinstance(event, Mapping)
                or event.get("schema") != self.EVENT_SCHEMA
                or event.get("action") != self.ACTION
                or event.get("resource") != resource
                or event.get("purpose") != self.PURPOSE
                or event.get("consent_granted") is not True
                or event.get("authorized") is not True):
            raise CCPPError("action_gate_receipt_rejected")
        return {
            "status": "ADMITTED",
            "execution_authorized": True,
            "action": self.ACTION,
            "resource": resource,
            "ledger_id": receipt_reference.get("ledger_id"),
            "sequence": receipt_reference.get("sequence"),
            "record_hash": receipt_reference.get("record_hash"),
        }


class CCPPOrchestratorGate(CCPPActionGate):
    EVENT_SCHEMA = "CRYPTIC-CCPP-ORCHESTRATOR-JOB-ADMISSION/1"
    ACTION = "orchestrator.job.schedule"
    PURPOSE = "orchestrator-job-schedule"


class CCPPMemoryPromotionGate(CCPPActionGate):
    EVENT_SCHEMA = "CRYPTIC-CCPP-MEMORY-PROMOTION/1"
    ACTION = "memory.promote"
    PURPOSE = "memory-promotion"


class CCPPAtlasIndexGate(CCPPActionGate):
    EVENT_SCHEMA = "CRYPTIC-CCPP-ATLAS-INDEX/1"
    ACTION = "atlas.index"
    PURPOSE = "atlas-index"


class CCPPTDOCArtifactGate(CCPPActionGate):
    EVENT_SCHEMA = "CRYPTIC-CCPP-TDOC-ARTIFACT-ADMISSION/1"
    ACTION = "tdoc.artifact.promote"
    PURPOSE = "tdoc-artifact-promotion"


class CCPPGODStageGate(CCPPActionGate):
    EVENT_SCHEMA = "CRYPTIC-CCPP-GOD-AUTHORIZATION/1"
    ACTION = "god.stage.admit"
    PURPOSE = "god-stage-admission"
