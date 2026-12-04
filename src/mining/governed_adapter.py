"""CCPP admission adapter for the unified miner and pool proof admission.

This is an opt-in boundary: callers must provide explicit source, purpose,
consent, and authorization. Existing consensus serialization and proof
verification remain unchanged and authoritative.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any, Mapping

from src.cryptic_policy.policy import (
    CCPPError, append_policy_receipt,
)
from src.mining.unified_engine import UnifiedMiningEngine, MiningEngineError


class GovernedMiningError(ValueError):
    """A mining request or result failed CCPP admission."""


def governed_mine(
    engine: UnifiedMiningEngine, profile_id: str, *,
    source_id: str, purpose: str, consent_granted: bool,
    authorized: bool, receipt_ledger: str | Path,
    max_attempts: int = 1_000_000, workers: int = 1,
    **inputs: Any,
):
    """Run a named mining profile only after explicit policy authorization.

    The engine's independent consensus verifier remains the proof authority.
    CCPP records request commitments and verified result metadata, not secrets
    or raw private payloads.
    """
    if not isinstance(engine, UnifiedMiningEngine):
        raise GovernedMiningError("unified_mining_engine_required")
    if not isinstance(source_id, str) or not source_id.strip():
        raise GovernedMiningError("source_id_required")
    if not isinstance(purpose, str) or not purpose.strip():
        raise GovernedMiningError("purpose_required")
    if consent_granted is not True or authorized is not True:
        raise GovernedMiningError("authorization_or_consent_missing")
    try:
        receipt = engine.mine(
            profile_id, max_attempts=max_attempts, workers=workers, **inputs,
        )
    except MiningEngineError as exc:
        raise GovernedMiningError("mining_request_rejected:" + str(exc)) from exc
    if receipt.verified is not True or receipt.status not in {
        "verified_candidate", "no_candidate",
    }:
        raise GovernedMiningError("mining_receipt_not_verified")
    candidate = dict(receipt.candidate) if receipt.candidate is not None else None
    try:
        candidate_bytes = json.dumps(
            candidate, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8") if candidate is not None else b""
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise GovernedMiningError("candidate_commitment_invalid") from exc
    candidate_commitment = hashlib.sha256(candidate_bytes).hexdigest() if candidate is not None else None
    issued_at = int(time.time())
    event = {
        "schema": "CRYPTIC-CCPP-MINING-ADMISSION/1",
        "source_id": source_id,
        "purpose": purpose,
        "consent_granted": True,
        "authorized": True,
        "issued_at": issued_at,
        "expires_at": issued_at + 300,
        "profile_id": receipt.profile_id,
        "receipt_schema": receipt.schema,
        "receipt_status": receipt.status,
        "receipt_verified": True,
        "attempts": receipt.attempts,
        "candidate_commitment": candidate_commitment,
        "verification": dict(receipt.verification),
    }
    try:
        persistence = append_policy_receipt(receipt_ledger, event)
    except CCPPError as exc:
        raise GovernedMiningError("policy_receipt_commit_failed") from exc
    return {
        "status": "ADMITTED",
        "execution_authorized": True,
        "mining_receipt": receipt.to_dict(),
        "policy_receipt": persistence,
    }


def governed_pool_admission(
    submission: Mapping[str, Any], *,
    source_id: str, purpose: str, consent_granted: bool,
    authorized: bool, receipt_ledger: str | Path,
    **verification_context: Any,
) -> dict[str, Any]:
    """Apply CCPP authorization/provenance gate before existing pool verifier."""
    if not isinstance(source_id, str) or not source_id.strip():
        raise GovernedMiningError("source_id_required")
    if not isinstance(purpose, str) or not purpose.strip():
        raise GovernedMiningError("purpose_required")
    if consent_granted is not True or authorized is not True:
        raise GovernedMiningError("authorization_or_consent_missing")
    from src.consensus.pool_admission import (
        PoolAdmissionError, admit_pool_submission,
    )
    try:
        admitted = admit_pool_submission(submission, **verification_context)
    except PoolAdmissionError as exc:
        raise GovernedMiningError("pool_proof_rejected:" + str(exc)) from exc
    if admitted.get("accepted") is not True:
        raise GovernedMiningError("pool_proof_not_accepted")
    issued_at = int(time.time())
    event = {
        "schema": "CRYPTIC-CCPP-POOL-ADMISSION/1",
        "source_id": source_id, "purpose": purpose,
        "consent_granted": True, "authorized": True,
        "issued_at": issued_at, "expires_at": issued_at + 300,
        "share_id": admitted["share_id"],
        "pool_id": admitted["pool_id"],
        "job_id": admitted["job_id"],
        "worker_id": admitted["worker_id"],
        "proof_hash": admitted["proof_hash"],
        "accepted_at": admitted["accepted_at"],
        "proof_profile": admitted["profile_id"],
    }
    try:
        persistence = append_policy_receipt(receipt_ledger, event)
    except CCPPError as exc:
        raise GovernedMiningError("policy_receipt_commit_failed") from exc
    return {"status": "ADMITTED", "share": admitted, "policy_receipt": persistence}
