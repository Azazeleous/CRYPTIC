"""CRYPTIC Computation Procedures & Policy v1.0.

Fail-closed policy primitives for provenance-bound, bounded, encrypted data
handling; B/P/D/V inverse admission; and append-only hash-chained receipts.

AES-GCM is provided by the maintained 'cryptography' package. This module
does not implement cryptographic primitives itself. Encryption keys are
caller-managed and must never be written to policy receipts or source control.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

SCHEMA = "CRYPTIC-CCPP-ENVELOPE/1"
RECEIPT_SCHEMA = "CRYPTIC-CCPP-RECEIPT/1"
LEDGER_SCHEMA = "CRYPTIC-CCPP-LEDGER/1"
CLASSIFICATIONS = frozenset({"public", "internal", "confidential", "restricted"})
MAX_OBJECT_BYTES = 64 * 1024 * 1024
MAX_SEGMENT_BYTES = 1024 * 1024
GENESIS = "0" * 64
_LEDGER_LOCK = threading.RLock()


class CCPPError(ValueError):
    """A CCPP operation failed closed."""


@dataclass(frozen=True)
class CCPPContext:
    source_id: str
    purpose: str
    classification: str
    consent_granted: bool
    authorized: bool
    max_bytes: int = MAX_OBJECT_BYTES
    segment_bytes: int = MAX_SEGMENT_BYTES
    object_id: str | None = None

    def validate(self, payload_size: int) -> None:
        if not isinstance(self.source_id, str) or not self.source_id.strip():
            raise CCPPError("source_id_required")
        if not isinstance(self.purpose, str) or not self.purpose.strip():
            raise CCPPError("purpose_required")
        if self.classification not in CLASSIFICATIONS:
            raise CCPPError("classification_invalid")
        if self.consent_granted is not True or self.authorized is not True:
            raise CCPPError("authorization_or_consent_missing")
        if isinstance(self.max_bytes, bool) or not isinstance(self.max_bytes, int):
            raise CCPPError("max_bytes_invalid")
        if isinstance(self.segment_bytes, bool) or not isinstance(self.segment_bytes, int):
            raise CCPPError("segment_bytes_invalid")
        if not 1 <= self.max_bytes <= MAX_OBJECT_BYTES:
            raise CCPPError("max_bytes_out_of_bounds")
        if not 1 <= self.segment_bytes <= MAX_SEGMENT_BYTES:
            raise CCPPError("segment_bytes_out_of_bounds")
        if payload_size < 0 or payload_size > self.max_bytes:
            raise CCPPError("payload_size_out_of_bounds")


@dataclass(frozen=True)
class EncryptedObject:
    schema: str
    object_id: str
    source_id: str
    purpose: str
    classification: str
    plaintext_size: int
    segment_bytes: int
    segments: tuple[Mapping[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "object_id": self.object_id,
            "source_id": self.source_id,
            "purpose": self.purpose,
            "classification": self.classification,
            "plaintext_size": self.plaintext_size,
            "segment_bytes": self.segment_bytes,
            "segments": [dict(item) for item in self.segments],
        }


@dataclass(frozen=True)
class InverseAdmission:
    status: str
    gates: Mapping[str, bool]
    passed: int
    required: int
    execution_authorized: bool
    policy: str = "ADMIT(F^-1)=B AND P AND D AND V"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")


def _aesgcm():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:
        raise CCPPError("cryptography_package_required_for_aes_gcm") from exc
    return AESGCM


def _aad(object_id: str, source_id: str, purpose: str, classification: str,
         index: int, count: int, plaintext_size: int) -> bytes:
    return _canonical({
        "schema": SCHEMA, "object_id": object_id, "source_id": source_id,
        "purpose": purpose, "classification": classification,
        "segment_index": index, "segment_count": count,
        "plaintext_size": plaintext_size,
    })


def encrypt_object(payload: bytes, context: CCPPContext, key: bytes) -> EncryptedObject:
    """Segment and AES-256-GCM encrypt bytes; no plaintext is persisted here."""
    if not isinstance(payload, bytes):
        raise TypeError("payload_must_be_bytes")
    context.validate(len(payload))
    if not isinstance(key, bytes) or len(key) != 32:
        raise CCPPError("aes_256_gcm_key_must_be_32_bytes")
    AESGCM = _aesgcm()
    object_id = context.object_id or str(uuid.uuid4())
    if not isinstance(object_id, str) or not object_id.strip():
        raise CCPPError("object_id_invalid")
    chunks = [payload[i:i + context.segment_bytes]
              for i in range(0, len(payload), context.segment_bytes)]
    if not chunks:
        chunks = [b""]
    cipher = AESGCM(key)
    encrypted = []
    for index, chunk in enumerate(chunks):
        nonce = os.urandom(12)
        aad = _aad(object_id, context.source_id, context.purpose,
                   context.classification, index, len(chunks), len(payload))
        ciphertext = cipher.encrypt(nonce, chunk, aad)
        encrypted.append({
            "index": index,
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
            "ciphertext_sha256": hashlib.sha256(ciphertext).hexdigest(),
        })
    return EncryptedObject(
        SCHEMA, object_id, context.source_id, context.purpose,
        context.classification, len(payload), context.segment_bytes,
        tuple(encrypted),
    )


def decrypt_object(envelope: EncryptedObject | Mapping[str, Any], key: bytes,
                   *, max_bytes: int = MAX_OBJECT_BYTES) -> bytes:
    """Authenticate every segment and reconstruct original bytes in index order."""
    item = envelope.to_dict() if isinstance(envelope, EncryptedObject) else dict(envelope)
    if item.get("schema") != SCHEMA:
        raise CCPPError("envelope_schema_invalid")
    size = item.get("plaintext_size")
    if isinstance(size, bool) or not isinstance(size, int) or not 0 <= size <= max_bytes:
        raise CCPPError("envelope_size_out_of_bounds")
    segments = item.get("segments")
    if not isinstance(segments, list) or not segments:
        raise CCPPError("segments_missing")
    if len(segments) > max(1, (max_bytes + 1) // 1):
        raise CCPPError("segment_count_out_of_bounds")
    if not isinstance(key, bytes) or len(key) != 32:
        raise CCPPError("aes_256_gcm_key_must_be_32_bytes")
    AESGCM = _aesgcm()
    cipher = AESGCM(key)
    output = bytearray()
    count = len(segments)
    for index, segment in enumerate(segments):
        if not isinstance(segment, Mapping) or segment.get("index") != index:
            raise CCPPError("segment_order_or_index_invalid")
        try:
            nonce = base64.b64decode(segment["nonce_b64"], validate=True)
            ciphertext = base64.b64decode(segment["ciphertext_b64"], validate=True)
        except Exception as exc:
            raise CCPPError("segment_encoding_invalid") from exc
        if len(nonce) != 12 or hashlib.sha256(ciphertext).hexdigest() != segment.get("ciphertext_sha256"):
            raise CCPPError("segment_integrity_mismatch")
        aad = _aad(
            item["object_id"], item["source_id"], item["purpose"],
            item["classification"], index, count, size,
        )
        try:
            output.extend(cipher.decrypt(nonce, ciphertext, aad))
        except Exception as exc:
            raise CCPPError("segment_authentication_failed") from exc
        if len(output) > size:
            raise CCPPError("decrypted_size_overflow")
    if len(output) != size:
        raise CCPPError("decrypted_size_mismatch")
    return bytes(output)


def evaluate_inverse_admission(evidence: Mapping[str, Any]) -> InverseAdmission:
    """Unknown/missing evidence is False. All B/P/D/V gates are mandatory."""
    if not isinstance(evidence, Mapping):
        evidence = {}
    gates = {
        "B": evidence.get("bijectivity_proven") is True,
        "P": evidence.get("parameters_preserved") is True,
        "D": evidence.get("dependencies_preserved") is True,
        "V": evidence.get("round_trip_verified") is True,
    }
    admitted = all(gates.values())
    return InverseAdmission(
        "ADMITTED" if admitted else "HELD", gates, sum(gates.values()),
        len(gates), admitted,
    )


def append_policy_receipt(path: str | os.PathLike[str],
                          event: Mapping[str, Any]) -> dict[str, Any]:
    """Append one canonical, hash-chained event and fsync before returning."""
    if not isinstance(event, Mapping):
        raise CCPPError("event_must_be_mapping")
    body = dict(event)
    _canonical(body)  # reject unsupported/non-deterministic values
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    with _LEDGER_LOCK:
        if target.is_symlink():
            raise CCPPError("ledger_path_must_not_be_symlink")
        flags = os.O_RDWR | os.O_CREAT | os.O_APPEND
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(target, flags, 0o600)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(descriptor, msvcrt.LK_LOCK, 1)
            else:
                import fcntl
                fcntl.flock(descriptor, fcntl.LOCK_EX)
            audit = verify_policy_ledger(target)
            if audit.get("valid") is not True:
                raise CCPPError("ledger_chain_invalid")
            with os.fdopen(os.dup(descriptor), "rb") as reader:
                reader.seek(0)
                lines = reader.read().splitlines()
            previous = GENESIS
            sequence = 0
            if lines:
                try:
                    last = json.loads(lines[-1])
                    previous = last["record_hash"]
                    sequence = last["sequence"] + 1
                except Exception as exc:
                    raise CCPPError("ledger_tail_invalid") from exc
            record = {
                "schema": LEDGER_SCHEMA, "sequence": sequence,
                "previous_hash": previous, "event": body,
            }
            record_hash = hashlib.sha256(_canonical(record)).hexdigest()
            record["record_hash"] = record_hash
            encoded = _canonical(record) + b"\n"
            written = os.write(descriptor, encoded)
            if written != len(encoded):
                raise CCPPError("ledger_append_incomplete")
            os.fsync(descriptor)
            return {"sequence": sequence, "record_hash": record_hash,
                    "persistence_status": "committed"}
        finally:
            try:
                if os.name == "nt":
                    import msvcrt
                    os.lseek(descriptor, 0, os.SEEK_SET)
                    msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(descriptor, fcntl.LOCK_UN)
            finally:
                os.close(descriptor)


def verify_policy_ledger(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Strictly verify every canonical JSONL record and hash-chain link."""
    target = Path(path).expanduser()
    if target.is_symlink():
        return {"valid": False, "records": 0, "invalid_line": None,
                "reason": "ledger_path_must_not_be_symlink", "tail_hash": GENESIS}
    if not target.exists():
        return {"valid": True, "records": 0, "invalid_line": None,
                "reason": None, "tail_hash": GENESIS}
    if not target.is_file():
        return {"valid": False, "records": 0, "invalid_line": None,
                "reason": "ledger_path_not_regular_file", "tail_hash": GENESIS}
    previous = GENESIS
    records = 0
    expected_keys = {"schema", "sequence", "previous_hash", "event", "record_hash"}
    try:
        with target.open("rb") as stream:
            for line_number, raw in enumerate(stream, 1):
                if len(raw) > 16 * 1024 * 1024:
                    raise ValueError("record_too_large")
                if not raw.endswith(b"\n"):
                    raise ValueError("missing_newline")
                record = json.loads(raw[:-1].decode("utf-8"))
                if not isinstance(record, dict) or set(record) != expected_keys:
                    raise ValueError("record_shape_invalid")
                if raw[:-1] != _canonical(record):
                    raise ValueError("record_not_canonical")
                supplied_hash = record["record_hash"]
                body = {key: value for key, value in record.items() if key != "record_hash"}
                if body.get("schema") != LEDGER_SCHEMA:
                    raise ValueError("schema_invalid")
                sequence = body.get("sequence")
                if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence != records:
                    raise ValueError("sequence_invalid")
                if body.get("previous_hash") != previous:
                    raise ValueError("previous_hash_invalid")
                if not isinstance(body.get("event"), dict):
                    raise ValueError("event_invalid")
                if (not isinstance(supplied_hash, str) or len(supplied_hash) != 64
                        or any(char not in "0123456789abcdef" for char in supplied_hash)):
                    raise ValueError("record_hash_invalid")
                expected_hash = hashlib.sha256(_canonical(body)).hexdigest()
                if supplied_hash != expected_hash:
                    raise ValueError("record_hash_mismatch")
                previous = supplied_hash
                records += 1
    except Exception as exc:
        return {"valid": False, "records": records, "invalid_line": records + 1,
                "reason": type(exc).__name__ + ":" + str(exc)[:160],
                "tail_hash": previous}
    return {"valid": True, "records": records, "invalid_line": None,
            "reason": None, "tail_hash": previous}

def make_receipt_reference(receipt: Mapping[str, Any], *, ledger_id: str) -> dict[str, Any]:
    """Create a non-secret pointer to one committed CCPP ledger record."""
    if not isinstance(receipt, Mapping):
        raise CCPPError("receipt_reference_source_invalid")
    sequence = receipt.get("sequence")
    record_hash = receipt.get("record_hash")
    if (isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 0
            or not isinstance(record_hash, str) or len(record_hash) != 64
            or any(char not in "0123456789abcdef" for char in record_hash)):
        raise CCPPError("receipt_reference_fields_invalid")
    if not isinstance(ledger_id, str) or not ledger_id.strip() or len(ledger_id) > 128:
        raise CCPPError("receipt_reference_ledger_id_invalid")
    return {
        "schema": "CRYPTIC-CCPP-RECEIPT-REFERENCE/1",
        "ledger_id": ledger_id,
        "sequence": sequence,
        "record_hash": record_hash,
    }


class CCPPReceiptVerifier:
    """Verify a receipt reference against a complete local CCPP hash chain.

    __call__ checks freshness at the current clock. verify_at supports
    historical certificate verification by checking validity at the signed
    operation timestamp rather than incorrectly requiring a historical receipt
    to remain unexpired today.
    """

    def __init__(self, ledger_path: str | os.PathLike[str], *, ledger_id: str,
                 max_age_seconds: int = 300, clock=time.time):
        if not isinstance(ledger_id, str) or not ledger_id.strip() or len(ledger_id) > 128:
            raise CCPPError("receipt_verifier_ledger_id_invalid")
        if (isinstance(max_age_seconds, bool) or not isinstance(max_age_seconds, int)
                or not 1 <= max_age_seconds <= 3600 or not callable(clock)):
            raise CCPPError("receipt_verifier_freshness_policy_invalid")
        self.ledger_path = Path(ledger_path).expanduser()
        self.ledger_id = ledger_id
        self.max_age_seconds = max_age_seconds
        self.clock = clock

    def __call__(self, reference: Mapping[str, Any]) -> dict[str, Any]:
        return self.verify_at(reference, int(self.clock()))

    def verify_at(self, reference: Mapping[str, Any], at_time: int) -> dict[str, Any]:
        if isinstance(at_time, bool) or not isinstance(at_time, int):
            return {"valid": False, "reason": "receipt_verification_time_invalid"}
        if not isinstance(reference, Mapping):
            return {"valid": False, "reason": "receipt_reference_invalid"}
        if reference.get("schema") != "CRYPTIC-CCPP-RECEIPT-REFERENCE/1":
            return {"valid": False, "reason": "receipt_reference_schema_invalid"}
        if reference.get("ledger_id") != self.ledger_id:
            return {"valid": False, "reason": "receipt_reference_ledger_mismatch"}
        sequence = reference.get("sequence")
        record_hash = reference.get("record_hash")
        if (isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 0
                or not isinstance(record_hash, str) or len(record_hash) != 64
                or any(char not in "0123456789abcdef" for char in record_hash)):
            return {"valid": False, "reason": "receipt_reference_fields_invalid"}
        audit = verify_policy_ledger(self.ledger_path)
        if audit.get("valid") is not True:
            return {"valid": False, "reason": "receipt_ledger_invalid"}
        if not self.ledger_path.is_file() or self.ledger_path.is_symlink():
            return {"valid": False, "reason": "receipt_ledger_missing_or_unsafe"}
        try:
            with self.ledger_path.open("rb") as stream:
                for raw in stream:
                    row = json.loads(raw[:-1].decode("utf-8"))
                    if row.get("sequence") == sequence:
                        if row.get("record_hash") != record_hash:
                            return {"valid": False, "reason": "receipt_hash_mismatch"}
                        event = row.get("event", {})
                        issued_at = event.get("issued_at") if isinstance(event, dict) else None
                        expires_at = event.get("expires_at") if isinstance(event, dict) else None
                        if (isinstance(issued_at, bool) or not isinstance(issued_at, int)
                                or isinstance(expires_at, bool) or not isinstance(expires_at, int)
                                or expires_at <= issued_at
                                or expires_at - issued_at > self.max_age_seconds
                                or issued_at > at_time + 30
                                or expires_at < at_time
                                or at_time - issued_at > self.max_age_seconds):
                            return {"valid": False, "reason": "receipt_expired_or_not_yet_valid"}
                        return {
                            "valid": True, "sequence": sequence,
                            "record_hash": record_hash,
                            "event_schema": event.get("schema"),
                            "event": dict(event),
                            "ledger_id": self.ledger_id,
                            "verified_at": at_time,
                        }
        except Exception:
            return {"valid": False, "reason": "receipt_lookup_failed"}
        return {"valid": False, "reason": "receipt_sequence_not_found"}
