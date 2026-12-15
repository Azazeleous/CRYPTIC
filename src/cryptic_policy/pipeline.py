"""Encrypted CCPP ingestion gateway for bounded source pages.

The gateway persists authenticated ciphertext envelopes only. Key material is
provided by an external key provider and is never written to disk or receipts.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from pathlib import Path
from typing import Any, Callable, Mapping

from src.cryptic_policy.policy import (
    CCPPContext, CCPPError, append_policy_receipt, decrypt_object,
    encrypt_object, verify_policy_ledger,
)
from src.ingestion.observation_log import canonical_bytes
from src.ingestion.source_registry import SourceDescriptor, SourcePage


class CCPPIngestionError(ValueError):
    """A secure ingestion operation failed closed."""


class CCPPIngestionGateway:
    """Persist encrypted source pages and their provenance receipts.

    context_for_source must return a fresh, explicitly authorized CCPPContext.
    key_provider receives that context and must return a 32-byte AES-256 key
    from a secret manager or protected local key store. No key is persisted.
    """

    def __init__(
        self, *, vault_dir: str | os.PathLike[str],
        receipt_ledger: str | os.PathLike[str],
        context_for_source: Callable[[SourceDescriptor], CCPPContext],
        key_provider: Callable[[CCPPContext], bytes],
        key_ref: str,
    ) -> None:
        if not callable(context_for_source) or not callable(key_provider):
            raise CCPPIngestionError("context_and_key_providers_required")
        if not isinstance(key_ref, str) or not key_ref.strip():
            raise CCPPIngestionError("nonsecret_key_reference_required")
        self.vault_dir = Path(vault_dir).expanduser()
        self.receipt_ledger = Path(receipt_ledger).expanduser()
        self.context_for_source = context_for_source
        self.key_provider = key_provider
        self.key_ref = key_ref
        self.vault_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.vault_dir.is_symlink() or not self.vault_dir.is_dir():
            raise CCPPIngestionError("vault_must_be_real_directory")
        self.receipt_ledger.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.receipt_ledger.exists() and self.receipt_ledger.is_symlink():
            raise CCPPIngestionError("receipt_ledger_symlink_forbidden")
        if os.name != "nt":
            os.chmod(self.vault_dir, 0o700)
            os.chmod(self.receipt_ledger.parent, 0o700)

    def audit(self) -> dict[str, Any]:
        if self.vault_dir.is_symlink() or not self.vault_dir.is_dir():
            return {"valid": False, "reason": "vault_directory_invalid"}
        ledger = verify_policy_ledger(self.receipt_ledger)
        if not ledger.get("valid"):
            return {"valid": False, "reason": "receipt_ledger_invalid",
                    "ledger": ledger}
        checked_objects = 0
        if self.receipt_ledger.exists():
            with self.receipt_ledger.open("rb") as stream:
                for line_number, raw in enumerate(stream, 1):
                    record = json.loads(raw[:-1].decode("utf-8"))
                    event = record["event"]
                    if event.get("schema") != "CRYPTIC-CCPP-INGESTION-OBJECT/1":
                        continue
                    name = event.get("object_path")
                    if (not isinstance(name, str) or Path(name).name != name
                            or not name.endswith(".ccpp.json")):
                        return {"valid": False, "reason": "vault_object_path_invalid",
                                "line": line_number, "ledger": ledger}
                    object_path = self.vault_dir / name
                    if object_path.is_symlink() or not object_path.is_file():
                        return {"valid": False, "reason": "vault_object_missing_or_unsafe",
                                "line": line_number, "ledger": ledger}
                    raw_object = object_path.read_bytes()
                    if hashlib.sha256(raw_object).hexdigest() != event.get("object_sha256"):
                        return {"valid": False, "reason": "vault_object_hash_mismatch",
                                "line": line_number, "ledger": ledger}
                    envelope = json.loads(raw_object.decode("utf-8"))
                    if (envelope.get("schema") != "CRYPTIC-CCPP-ENVELOPE/1"
                            or envelope.get("object_id") != event.get("object_id")
                            or not isinstance(envelope.get("segments"), list)
                            or not envelope["segments"]):
                        return {"valid": False, "reason": "vault_envelope_invalid",
                                "line": line_number, "ledger": ledger}
                    checked_objects += 1
        return {"valid": True, "ledger": ledger, "checked_objects": checked_objects,
                "vault_dir": str(self.vault_dir), "storage_mode": "encrypted_only"}

    def seal_page(self, descriptor: SourceDescriptor, page: SourcePage) -> dict[str, Any]:
        if not isinstance(descriptor, SourceDescriptor) or not isinstance(page, SourcePage):
            raise CCPPIngestionError("registered_source_contracts_required")
        descriptor.validate()
        page.validate(descriptor, descriptor.max_page_size)
        if descriptor.read_only is not True:
            raise CCPPIngestionError("source_must_be_read_only")
        context = self.context_for_source(descriptor)
        if not isinstance(context, CCPPContext):
            raise CCPPIngestionError("context_provider_returned_invalid_context")
        if context.source_id != descriptor.source_id:
            raise CCPPIngestionError("context_source_mismatch")
        if context.consent_granted is not True or context.authorized is not True:
            raise CCPPIngestionError("source_not_authorized")
        payload = canonical_bytes({
            "schema": "CRYPTIC-CCPP-OBSERVATION-PAGE/1",
            "source_id": descriptor.source_id,
            "source_kind": descriptor.source_kind,
            "source_schema": page.schema_id,
            "observed_at": page.observed_at,
            "item_count": len(page.items),
            "items": [dict(item) for item in page.items],
            "next_cursor_sha256": (
                hashlib.sha256(page.next_cursor.encode("utf-8")).hexdigest()
                if page.next_cursor is not None else None
            ),
        })
        context.validate(len(payload))
        key = self.key_provider(context)
        if not isinstance(key, bytes) or len(key) != 32:
            raise CCPPIngestionError("key_provider_must_return_32_byte_key")
        envelope = encrypt_object(payload, context, key)
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", envelope.object_id):
            raise CCPPIngestionError("object_id_not_safe_for_vault_path")
        encoded = canonical_bytes(envelope.to_dict())
        object_path = self.vault_dir / (envelope.object_id + ".ccpp.json")
        if object_path.exists() or object_path.is_symlink():
            raise CCPPIngestionError("encrypted_object_path_collision")
        temporary = self.vault_dir / ("." + uuid.uuid4().hex + ".tmp")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor_fd = os.open(temporary, flags, 0o600)
        try:
            view = memoryview(encoded)
            while view:
                written = os.write(descriptor_fd, view)
                if written <= 0:
                    raise CCPPIngestionError("encrypted_object_write_incomplete")
                view = view[written:]
            os.fsync(descriptor_fd)
        finally:
            os.close(descriptor_fd)
        try:
            # Hard-link creation is atomic and refuses to overwrite an existing
            # object, unlike replace(). The temporary file is on the same volume.
            os.link(temporary, object_path)
            temporary.unlink()
            if os.name != "nt":
                directory_fd = os.open(self.vault_dir, os.O_RDONLY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
        finally:
            if temporary.exists():
                temporary.unlink()
        persisted = object_path.read_bytes()
        if hashlib.sha256(persisted).hexdigest() != hashlib.sha256(encoded).hexdigest():
            raise CCPPIngestionError("encrypted_object_persistence_mismatch")
        # Independent authenticated reconstruction occurs before admission.
        recovered = decrypt_object(envelope, key, max_bytes=context.max_bytes)
        if recovered != payload:
            raise CCPPIngestionError("encrypted_object_round_trip_failed")
        event = {
            "schema": "CRYPTIC-CCPP-INGESTION-OBJECT/1",
            "source_id": descriptor.source_id,
            "source_kind": descriptor.source_kind,
            "source_schema": page.schema_id,
            "observed_at": page.observed_at,
            "item_count": len(page.items),
            "object_id": envelope.object_id,
            "object_path": object_path.name,
            "object_sha256": hashlib.sha256(persisted).hexdigest(),
            "plaintext_sha256": hashlib.sha256(payload).hexdigest(),
            "plaintext_bytes": len(payload),
            "classification": context.classification,
            "purpose": context.purpose,
            "key_ref": self.key_ref,
            "consent_granted": True,
            "authorized": True,
            "round_trip_verified": True,
            "storage_mode": "encrypted_only",
        }
        try:
            receipt = append_policy_receipt(self.receipt_ledger, event)
        except CCPPError as exc:
            raise CCPPIngestionError("receipt_commit_failed_ciphertext_retained") from exc
        return {
            "sequence": receipt["sequence"],
            "record_hash": receipt["record_hash"],
            "object_id": envelope.object_id,
            "object_path": object_path.name,
            "object_sha256": event["object_sha256"],
            "item_count": len(page.items),
            "persistence_status": "committed",
            "round_trip_verified": True,
        }
