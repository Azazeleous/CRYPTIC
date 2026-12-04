"""Adapter to the existing host-authoritative GOD network gate.

The Sovereign Operating System GOD v1 gate currently recognizes a finite
capability allowlist that does not include GCF consensus submission. This
adapter therefore denies by default until that upstream gate explicitly adds
and authorizes the GCF capability. It never reads or copies the private policy.
"""
from __future__ import annotations

import os
from typing import Any, Callable, Mapping

from src.consensus.gcf import GateResult, canonical_bytes, sha256_hex



def _ccpp_god_proposal_admitted(
    proposal: Mapping[str, Any],
    receipt_verifier: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None,
    receipt_resolver: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None,
    *,
    required: bool,
) -> tuple[bool, str]:
    if not required:
        return True, "CCPP_NOT_REQUIRED"
    if not callable(receipt_verifier) or not callable(receipt_resolver):
        return False, "CCPP_RECEIPT_CONFIGURATION_MISSING"
    try:
        reference = receipt_resolver(proposal)
        proposal_issued_at = proposal.get("issued_at")
        verify_at = getattr(receipt_verifier, "verify_at", None)
        if callable(verify_at):
            if isinstance(proposal_issued_at, bool) or not isinstance(proposal_issued_at, int):
                return False, "GOD_PROPOSAL_TIMESTAMP_REQUIRED_FOR_CCPP"
            result = verify_at(reference, proposal_issued_at)
        else:
            result = receipt_verifier(reference)
    except Exception:
        return False, "CCPP_RECEIPT_VERIFICATION_FAILED"
    event = result.get("event") if isinstance(result, Mapping) else None
    proposal_digest = sha256_hex(canonical_bytes(dict(proposal)))
    if (not isinstance(reference, Mapping)
            or not isinstance(result, Mapping)
            or result.get("valid") is not True
            or result.get("record_hash") != reference.get("record_hash")
            or not isinstance(event, Mapping)
            or event.get("schema") != "CRYPTIC-CCPP-GOD-AUTHORIZATION/1"
            or event.get("action") != "god.stage.admit"
            or event.get("purpose") != "god-stage-admission"
            or event.get("stage") != "gcf-proposal"
            or event.get("resource") != proposal_digest
            or event.get("consent_granted") is not True
            or event.get("authorized") is not True):
        return False, "CCPP_GOD_RECEIPT_REJECTED"
    return True, "CCPP_GOD_RECEIPT_VERIFIED"


class GODNetworkAuthorizer:
    CAPABILITY = "gcf.consensus.propose"

    def __init__(self, god_gate: Any | None = None, *, endpoint: str | None = None,
                 ccpp_receipt_verifier: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
                 ccpp_receipt_resolver: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
                 require_ccpp: bool = False):
        if not isinstance(require_ccpp, bool):
            raise ValueError("GOD_CCPP_POLICY_FLAG_INVALID")
        if require_ccpp and (not callable(ccpp_receipt_verifier) or not callable(ccpp_receipt_resolver)):
            raise ValueError("GOD_CCPP_RECEIPT_CONFIGURATION_REQUIRED")
        self.god_gate = god_gate
        self.endpoint = endpoint if endpoint is not None else os.getenv("GCF_CONSENSUS_ENDPOINT", "")
        self.ccpp_receipt_verifier = ccpp_receipt_verifier
        self.ccpp_receipt_resolver = ccpp_receipt_resolver
        self.require_ccpp = require_ccpp

    def __call__(self, requested_capability: str, proposal: Mapping[str, Any]) -> GateResult:
        if requested_capability != "gcf.propose":
            return GateResult(False, "GOD_CAPABILITY_SCOPE_MISMATCH")
        if not isinstance(proposal, Mapping):
            return GateResult(False, "GOD_PROPOSAL_INVALID")
        ccpp_allowed, ccpp_reason = _ccpp_god_proposal_admitted(
            proposal, self.ccpp_receipt_verifier, self.ccpp_receipt_resolver,
            required=self.require_ccpp,
        )
        if not ccpp_allowed:
            return GateResult(False, ccpp_reason)
        if self.god_gate is None:
            return GateResult(False, "GOD_GATE_NOT_CONNECTED")
        if not self.endpoint:
            return GateResult(False, "GCF_CONSENSUS_ENDPOINT_NOT_CONFIGURED")
        if not callable(getattr(self.god_gate, "runnable", None)):
            return GateResult(False, "GOD_GATE_RUNNABLE_INTERFACE_MISSING")
        try:
            decision = self.god_gate.runnable(self.CAPABILITY, self.endpoint)
        except Exception:
            return GateResult(False, "GOD_GATE_EVALUATION_ERROR")
        if not isinstance(decision, Mapping) or decision.get("allowed") is not True:
            reason = decision.get("reason", "GOD_POLICY_DENIED") if isinstance(decision, Mapping) else "GOD_POLICY_INVALID_RESPONSE"
            return GateResult(False, str(reason)[:160])
        return GateResult(True, "GOD_AUTHORIZED_GCF_PROPOSAL")

class ValidatorSetProposalAuthorizer:
    """Authorize proposal admission from the active validator-set policy.

    This replaces a separate GOD network round-trip for the GCF proposal gate.
    It does not grant finality: GCF still requires its existing weighted
    PREVOTE and PRECOMMIT quorum (> 2/3) before a candidate can finalize.
    """

    def __init__(self, validator_set: Any, *,
                 ccpp_receipt_verifier: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
                 ccpp_receipt_resolver: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
                 require_ccpp: bool = False):
        if not isinstance(require_ccpp, bool):
            raise ValueError("GOD_CCPP_POLICY_FLAG_INVALID")
        if require_ccpp and (not callable(ccpp_receipt_verifier) or not callable(ccpp_receipt_resolver)):
            raise ValueError("GOD_CCPP_RECEIPT_CONFIGURATION_REQUIRED")
        self.ccpp_receipt_verifier = ccpp_receipt_verifier
        self.ccpp_receipt_resolver = ccpp_receipt_resolver
        self.require_ccpp = require_ccpp
        if (not isinstance(getattr(validator_set, "network_id", None), str)
                or not isinstance(getattr(validator_set, "epoch", None), int)
                or not isinstance(getattr(validator_set, "validators", None), Mapping)):
            raise ValueError("validator_set_policy_invalid")
        self.validator_set = validator_set

    def __call__(self, requested_capability: str,
                 proposal: Mapping[str, Any]) -> GateResult:
        if requested_capability != "gcf.propose":
            return GateResult(False, "VALIDATOR_POLICY_CAPABILITY_SCOPE_MISMATCH")
        if not isinstance(proposal, Mapping):
            return GateResult(False, "VALIDATOR_POLICY_PROPOSAL_INVALID")
        ccpp_allowed, ccpp_reason = _ccpp_god_proposal_admitted(
            proposal, self.ccpp_receipt_verifier, self.ccpp_receipt_resolver,
            required=self.require_ccpp,
        )
        if not ccpp_allowed:
            return GateResult(False, ccpp_reason)
        if (proposal.get("network_id") != self.validator_set.network_id
                or proposal.get("epoch") != self.validator_set.epoch):
            return GateResult(False, "VALIDATOR_POLICY_NETWORK_OR_EPOCH_MISMATCH")
        validator_id = proposal.get("proposer_id")
        proposer_key = proposal.get("proposer_public_key")
        validator = self.validator_set.validators.get(validator_id)
        if validator is None:
            return GateResult(False, "PROPOSER_NOT_IN_ACTIVE_VALIDATOR_SET")
        if (not isinstance(proposer_key, str)
                or proposer_key != validator.public_key_hex):
            return GateResult(False, "PROPOSER_KEY_DOES_NOT_MATCH_VALIDATOR_SET")
        return GateResult(True, "ACTIVE_VALIDATOR_PROPOSER")
