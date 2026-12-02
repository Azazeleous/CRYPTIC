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
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(descriptor, msvcrt.LK_LOCK, 1)
            else:
                import fcntl
                fcntl.flock(descriptor, fcntl.LOCK_EX)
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
    """Verify every sequence link and record hash in a CCPP JSONL ledger."""
    target = Path(path).expanduser()
    if not target.exists():
        return {"valid": True, "records": 0, "invalid_line": None,
                "tail_hash": GENESIS}
    previous = GENESIS
    records = 0
    with target.open("rb") as stream:
        for line_number, raw in enumerate(stream, 1):
            if not raw.strip():
                continue
            try:
                record = json.loads(raw)
                supplied_hash = record.pop("record_hash")
                if record.get("schema") != LEDGER_SCHEMA:
                    raise ValueError("schema")
                if record.get("sequence") != records or record.get("previous_hash") != previous:
                    raise ValueError("chain")
                expected = hashlib.sha256(_canonical(record)).hexdigest()
                if supplied_hash != expected:
                    raise ValueError("hash")
            except Exception:
                return {"valid": False, "records": records,
                        "invalid_line": line_number, "tail_hash": previous}
            previous = supplied_hash
            records += 1
    return {"valid": True, "records": records, "invalid_line": None,
            "tail_hash": previous}
