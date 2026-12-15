"""Cryptic Computation Procedures and Policy (CCPP), version 1."""
from __future__ import annotations
import base64, hashlib, json, secrets, time
from dataclasses import asdict, dataclass, replace
from typing import Any, Callable, Mapping

POLICY = "CRYPTIC-COMPUTATION-POLICY/1"
RECEIPT = "CRYPTIC-CCPP-RECEIPT/1"
INVERSE_POLICY = "ADMIT(F^-1)=B AND P AND D AND V"
CLASSES = {"PUBLIC": 0, "INTERNAL": 1, "CONFIDENTIAL": 2, "RESTRICTED": 3}
MINING_PROFILES = {"sha256d-80-v1", "four-lane-sha256-v1", "hccgn-work-v1"}
OPERATIONS = {"ingest", "normalize", "segment", "encrypt", "decrypt", "hash",
              "verify", "mine", "index", "export", "repair", "inverse"}
MAX_INPUT = 64 * 1024 * 1024
MAX_SEGMENT = 4 * 1024 * 1024
MAX_SEGMENTS = 4096

class CCPPError(ValueError):
    """A policy, transform, or receipt operation failed closed."""

def digest(data: bytes) -> str:
    if not isinstance(data, bytes): raise CCPPError("bytes_required")
    return hashlib.sha256(data).hexdigest()

def _hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)

def _canonical(value: Any) -> bytes:
    try: return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
    except (TypeError, ValueError) as exc: raise CCPPError("canonical_json_rejected") from exc

@dataclass(frozen=True)
class ComputationContext:
    actor_id: str
    authenticated: bool
    capabilities: tuple[str, ...]
    scope: str
    source_id: str
    source_digest: str
    classification: str = "INTERNAL"
    max_input_bytes: int = MAX_INPUT
    max_steps: int = 100_000_000
    max_workers: int = 64

@dataclass(frozen=True)
class PolicyDecision:
    schema: str
    decision_id: str
    policy: str
    operation: str
    status: str
    execution_authorized: bool
    gates: Mapping[str, bool]
    reasons: tuple[str, ...]
    source_digest: str
    algorithm_id: str | None
    issued_at: int
    evidence_id: str | None = None
    ledger: Mapping[str, Any] | None = None
    def to_dict(self):
        return {**asdict(self), "gates": dict(self.gates),
                "reasons": list(self.reasons),
                "ledger": dict(self.ledger) if self.ledger else None}

def _posint(v):
    return isinstance(v, int) and not isinstance(v, bool) and v > 0

def evaluate_computation(context: ComputationContext, *, operation: str,
                         algorithm_id: str | None, input_size: int,
                         requested_steps: int = 1, workers: int = 1,
                         output_classification: str | None = None,
                         external_destination: bool = False,
                         now: int | None = None) -> PolicyDecision:
    if not isinstance(context, ComputationContext): raise CCPPError("computation_context_required")
    if not isinstance(operation, str) or operation not in OPERATIONS: raise CCPPError("operation_unsupported")
    if not isinstance(context.capabilities, tuple) or any(not isinstance(x, str) for x in context.capabilities):
        raise CCPPError("capabilities_must_be_tuple_of_strings")
    capability = {"mine":"compute.mine", "encrypt":"crypto.encrypt",
                  "decrypt":"crypto.decrypt", "export":"data.export"}.get(operation, "compute."+operation)
    source_class = context.classification
    output_class = output_classification or source_class
    resource_ok = ((input_size == 0 or _posint(input_size))
                   and all(_posint(x) for x in (context.max_input_bytes, context.max_steps,
                                                context.max_workers, requested_steps, workers))
                   and input_size <= context.max_input_bytes
                   and requested_steps <= context.max_steps and workers <= context.max_workers)
    gates = {
        "IDENTITY": bool(isinstance(context.actor_id, str) and context.actor_id and context.authenticated is True),
        "CAPABILITY": capability in context.capabilities,
        "SCOPE": bool(isinstance(context.scope, str) and context.scope.strip()),
        "PROVENANCE": bool(isinstance(context.source_id, str) and context.source_id.strip()
                           and _hex64(context.source_digest)),
        "RESOURCE_BOUNDS": resource_ok,
        "ALGORITHM": (isinstance(algorithm_id, str) and algorithm_id in MINING_PROFILES if operation == "mine"
                      else algorithm_id is None or (isinstance(algorithm_id, str) and bool(algorithm_id.strip()))),
        "CLASSIFICATION": (isinstance(source_class, str) and source_class in CLASSES
                           and isinstance(output_class, str) and output_class in CLASSES
                           and CLASSES[output_class] >= CLASSES[source_class]),
        "EGRESS": (not external_destination or source_class == "PUBLIC"
                   or "data.export" in context.capabilities
                   or "data.export."+str(source_class).lower() in context.capabilities),
    }
    stamp = int(time.time()) if now is None else now
    if isinstance(stamp, bool) or not isinstance(stamp, int) or stamp < 0: raise CCPPError("clock_invalid")
    admitted = all(gates.values())
    return PolicyDecision(RECEIPT, secrets.token_hex(16), POLICY, operation,
        "ADMITTED" if admitted else "HELD", admitted, gates,
        tuple(k.lower()+"_failed" for k,v in gates.items() if not v),
        context.source_digest if _hex64(context.source_digest) else "",
        algorithm_id, stamp)

def finalize_computation(decision: PolicyDecision, *, independently_verified: bool,
                         evidence_id: str) -> PolicyDecision:
    if not isinstance(decision, PolicyDecision): raise CCPPError("policy_decision_required")
    gates = dict(decision.gates)
    gates["RESULT_VERIFICATION"] = independently_verified is True
    gates["VERIFICATION_EVIDENCE"] = isinstance(evidence_id, str) and bool(evidence_id.strip())
    reasons = list(decision.reasons)
    if not gates["RESULT_VERIFICATION"]: reasons.append("result_verification_failed_or_unknown")
    if not gates["VERIFICATION_EVIDENCE"]: reasons.append("verification_evidence_missing")
    admitted = all(gates.values())
    return replace(decision, status="ADMITTED" if admitted else "HELD",
                   execution_authorized=admitted, gates=gates, reasons=tuple(reasons),
                   evidence_id=evidence_id if gates["VERIFICATION_EVIDENCE"] else None)

def evaluate_inverse(evidence: Mapping[str, Any], *, now: int | None = None) -> PolicyDecision:
    if not isinstance(evidence, Mapping): raise CCPPError("inverse_evidence_mapping_required")
    cases = evidence.get("round_trip_cases")
    gates = {
        "B": evidence.get("bijectivity_proven") is True
             and bool(evidence.get("domain_description")) and bool(evidence.get("codomain_description")),
        "P": evidence.get("parameters_preserved") is True and _hex64(evidence.get("parameters_digest")),
        "D": evidence.get("dependencies_preserved") is True and _hex64(evidence.get("dependency_order_digest")),
        "V": evidence.get("round_trip_verified") is True and _posint(cases)
             and bool(evidence.get("independent_verifier_id"))
             and bool(evidence.get("verification_receipt_id")),
    }
    stamp = int(time.time()) if now is None else now
    if isinstance(stamp, bool) or not isinstance(stamp, int) or stamp < 0: raise CCPPError("clock_invalid")
    admitted = all(gates.values())
    src = evidence.get("source_digest", "")
    return PolicyDecision(RECEIPT, secrets.token_hex(16), INVERSE_POLICY, "inverse",
        "ADMITTED" if admitted else "HELD", admitted, gates,
        tuple("inverse_gate_"+k.lower()+"_failed" for k,v in gates.items() if not v),
        src if _hex64(src) else "", evidence.get("transform_id"), stamp,
        evidence.get("verification_receipt_id") if isinstance(evidence.get("verification_receipt_id"), str) else None)

def segment_bytes(data: bytes, *, chunk_size: int = 262144) -> dict[str, Any]:
    if not isinstance(data, bytes): raise CCPPError("bytes_required")
    if len(data) > MAX_INPUT: raise CCPPError("input_size_exceeded")
    if not _posint(chunk_size) or chunk_size > MAX_SEGMENT: raise CCPPError("chunk_size_out_of_bounds")
    parts = [data[i:i+chunk_size] for i in range(0, len(data), chunk_size)]
    if len(parts) > MAX_SEGMENTS: raise CCPPError("segment_count_exceeded")
    return {"schema":"CRYPTIC-SEGMENT-MANIFEST/1", "total_bytes":len(data),
            "whole_sha256":digest(data), "chunk_size":chunk_size,
            "segments":[{"index":i,"offset":i*chunk_size,"length":len(p),
                         "sha256":digest(p),"data":p} for i,p in enumerate(parts)]}

def seal_bytes(data: bytes, key: bytes, *, key_id: str,
               classification: str, chunk_size: int = 262144) -> dict[str, Any]:
    if not isinstance(key, bytes) or len(key) != 32: raise CCPPError("aes256_key_must_be_32_bytes")
    if not isinstance(key_id, str) or not key_id or len(key_id) > 256: raise CCPPError("key_id_invalid")
    if classification not in CLASSES: raise CCPPError("classification_invalid")
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc: raise CCPPError("cryptography_dependency_missing") from exc
    segmented = segment_bytes(data, chunk_size=chunk_size)
    object_id, chunks, aes = secrets.token_hex(16), [], AESGCM(key)
    for seg in segmented["segments"]:
        nonce = secrets.token_bytes(12)
        aad = _canonical({"schema":"CRYPTIC-AEAD-ENVELOPE/1","object_id":object_id,
            "key_id":key_id,"classification":classification,"whole_sha256":segmented["whole_sha256"],
            "total_bytes":len(data),"total_chunks":len(segmented["segments"]),
            "index":seg["index"],"offset":seg["offset"],"length":seg["length"]})
        chunks.append({"index":seg["index"],"offset":seg["offset"],"length":seg["length"],
            "sha256":seg["sha256"],"nonce_b64":base64.b64encode(nonce).decode(),
            "ciphertext_b64":base64.b64encode(aes.encrypt(nonce,seg["data"],aad)).decode()})
    return {"schema":"CRYPTIC-AEAD-ENVELOPE/1","algorithm":"AES-256-GCM",
        "object_id":object_id,"key_id":key_id,"classification":classification,
        "whole_sha256":segmented["whole_sha256"],"total_bytes":len(data),
        "chunk_size":chunk_size,"chunks":chunks}

def open_bytes(envelope: Mapping[str, Any], key: bytes) -> bytes:
    if not isinstance(envelope, Mapping) or envelope.get("schema") != "CRYPTIC-AEAD-ENVELOPE/1":
        raise CCPPError("envelope_schema_invalid")
    if envelope.get("algorithm") != "AES-256-GCM": raise CCPPError("envelope_algorithm_unsupported")
    if not isinstance(key, bytes) or len(key) != 32: raise CCPPError("aes256_key_must_be_32_bytes")
    chunks, total = envelope.get("chunks"), envelope.get("total_bytes")
    if (not isinstance(chunks,list) or len(chunks)>MAX_SEGMENTS or not isinstance(total,int)
        or isinstance(total,bool) or total<0 or total>MAX_INPUT or not _hex64(envelope.get("whole_sha256"))
        or envelope.get("classification") not in CLASSES):
        raise CCPPError("envelope_metadata_invalid")
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc: raise CCPPError("cryptography_dependency_missing") from exc
    out, seen, aes = bytearray(), set(), AESGCM(key)
    for i, chunk in enumerate(chunks):
        try:
            if not isinstance(chunk,Mapping) or chunk.get("index") != i or chunk.get("offset") != len(out):
                raise ValueError("chunk_order")
            nonce = base64.b64decode(chunk["nonce_b64"], validate=True)
            cipher = base64.b64decode(chunk["ciphertext_b64"], validate=True)
            length = chunk["length"]
            if len(nonce)!=12 or nonce in seen or not isinstance(length,int) or isinstance(length,bool) or not 0<=length<=MAX_SEGMENT:
                raise ValueError("chunk_shape")
            seen.add(nonce)
            aad = _canonical({"schema":"CRYPTIC-AEAD-ENVELOPE/1","object_id":envelope["object_id"],
                "key_id":envelope["key_id"],"classification":envelope["classification"],
                "whole_sha256":envelope["whole_sha256"],"total_bytes":total,"total_chunks":len(chunks),
                "index":i,"offset":len(out),"length":length})
            plain = aes.decrypt(nonce,cipher,aad)
            if len(plain)!=length or digest(plain)!=chunk.get("sha256"): raise ValueError("segment_digest")
            out.extend(plain)
        except Exception as exc: raise CCPPError("envelope_authentication_or_integrity_failed") from exc
    result = bytes(out)
    if len(result)!=total or digest(result)!=envelope["whole_sha256"]: raise CCPPError("whole_object_integrity_mismatch")
    return result

def append_receipt(decision: PolicyDecision,
                   ledger_append: Callable[[str, Mapping[str, Any]], Mapping[str, Any]]) -> PolicyDecision:
    if not isinstance(decision,PolicyDecision) or not callable(ledger_append):
        raise CCPPError("decision_and_ledger_callback_required")
    payload = decision.to_dict()
    payload["receipt_digest"] = hashlib.sha256(_canonical(payload)).hexdigest()
    try: result = ledger_append("cryptic.ccpp.receipt",payload)
    except Exception as exc: raise CCPPError("ccpp_ledger_append_failed") from exc
    rh = result.get("record_hash") if isinstance(result,Mapping) else None
    if not _hex64(rh): raise CCPPError("ccpp_ledger_append_unconfirmed")
    return replace(decision,ledger={"status":"committed","sequence":result.get("sequence"),"record_hash":rh})

def _fingerprint(value: Any) -> str:
    def norm(x):
        if hasattr(x,"__dataclass_fields__"): return norm(asdict(x))
        if isinstance(x,bytes): return {"encoding":"hex","value":x.hex()}
        if isinstance(x,Mapping): return {k:norm(x[k]) for k in sorted(x)}
        if isinstance(x,(list,tuple)): return [norm(v) for v in x]
        if x is None or isinstance(x,(str,bool,int,float)): return x
        raise CCPPError("request_value_unsupported")
    return hashlib.sha256(_canonical(norm(value))).hexdigest()

class CCPPMiningAdapter:
    """Fail-closed wrapper for UnifiedMiningEngine and PoolCoordinator."""
    def __init__(self, *, engine: Any, context_provider: Callable[...,ComputationContext],
                 ledger_append=None):
        if engine is None or not callable(context_provider): raise CCPPError("engine_and_context_provider_required")
        self.engine,self.context_provider,self.ledger_append = engine,context_provider,ledger_append
    def mine(self, profile_id: str, **kwargs):
        fp = _fingerprint({"profile_id":profile_id,**kwargs})
        steps, workers = kwargs.get("max_attempts",1_000_000), kwargs.get("workers",1)
        size = len(_canonical({"profile_id":profile_id,"inputs":kwargs}))
        ctx = self.context_provider(operation="mine",source_digest=fp,input_size=size,
                                    requested_steps=steps,workers=workers)
        if not isinstance(ctx, ComputationContext) or ctx.source_digest != fp:
            raise CCPPError("context_source_digest_mismatch")
        pre = evaluate_computation(ctx,operation="mine",algorithm_id=profile_id,
                                   input_size=size,requested_steps=steps,workers=workers)
        if not pre.execution_authorized: raise CCPPError("mining_policy_held:"+",".join(pre.reasons))
        receipt = self.engine.mine(profile_id,**kwargs)
        candidate = receipt.candidate if isinstance(receipt.candidate,Mapping) else {}
        verification = receipt.verification if isinstance(receipt.verification,Mapping) else {}
        evidence = verification.get("proof_hash") or candidate.get("proof_hash") or receipt.schema
        final = finalize_computation(pre,independently_verified=receipt.verified is True,evidence_id=str(evidence))
        if self.ledger_append: final = append_receipt(final,self.ledger_append)
        return replace(receipt,metrics={**dict(receipt.metrics),"ccpp":final.to_dict()})
    def submit_share(self, coordinator, submission: Mapping[str,Any], *, authenticated_worker_id: str):
        job = submission.get("job") if isinstance(submission,Mapping) else None
        if coordinator is None or not isinstance(job,Mapping): raise CCPPError("pool_coordinator_and_signed_job_required")
        fp = _fingerprint(job); size = len(_canonical(job)); steps = job.get("max_attempts",1)
        if not isinstance(authenticated_worker_id,str) or not authenticated_worker_id:
            raise CCPPError("authenticated_worker_identity_required")
        ctx = self.context_provider(operation="mine",source_digest=fp,input_size=size,
            requested_steps=steps,workers=1,actor_id=authenticated_worker_id)
        if not isinstance(ctx, ComputationContext) or ctx.source_digest != fp or ctx.actor_id != authenticated_worker_id:
            raise CCPPError("pool_context_identity_or_provenance_mismatch")
        pre = evaluate_computation(ctx,operation="mine",algorithm_id="hccgn-work-v1",
            input_size=size,requested_steps=steps,workers=1)
        if not pre.execution_authorized: raise CCPPError("pool_submission_policy_held:"+",".join(pre.reasons))
        result = coordinator.submit_share(submission,authenticated_worker_id=authenticated_worker_id)
        final = finalize_computation(pre,independently_verified=result.get("accepted") is True,
                                     evidence_id=str(result.get("share_id","")))
        if self.ledger_append: final = append_receipt(final,self.ledger_append)
        return {**result,"ccpp":final.to_dict()}

class CCPPGuard:
    """Shared guard for SOS, Atlas, memory, ingestion, and other service callbacks."""
    def __init__(self, context_provider: Callable[...,ComputationContext], ledger_append=None):
        if not callable(context_provider): raise CCPPError("context_provider_required")
        self.context_provider,self.ledger_append = context_provider,ledger_append
    def execute(self, operation: str, *, algorithm_id: str | None, input_data: bytes,
                callback: Callable[[],Any], verify_result: Callable[[Any],bool],
                requested_steps: int=1, workers: int=1):
        if not isinstance(input_data,bytes) or not callable(callback) or not callable(verify_result):
            raise CCPPError("guard_input_callback_and_verifier_required")
        fp = digest(input_data)
        ctx = self.context_provider(operation=operation,source_digest=fp,input_size=len(input_data),
                                    requested_steps=requested_steps,workers=workers)
        if not isinstance(ctx, ComputationContext) or ctx.source_digest != fp:
            raise CCPPError("context_source_digest_mismatch")
        pre = evaluate_computation(ctx,operation=operation,algorithm_id=algorithm_id,
            input_size=len(input_data),requested_steps=requested_steps,workers=workers)
        if not pre.execution_authorized: raise CCPPError("computation_policy_held:"+",".join(pre.reasons))
        result = callback()
        try: verified = verify_result(result) is True
        except Exception: verified = False
        final = finalize_computation(pre,independently_verified=verified,
                                     evidence_id="callback:"+pre.decision_id)
        if self.ledger_append: final = append_receipt(final,self.ledger_append)
        if not final.execution_authorized: raise CCPPError("computation_result_held:"+",".join(final.reasons))
        return result,final
