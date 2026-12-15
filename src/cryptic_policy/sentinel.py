"""Sentinel audit for CCPP receipt chains and encrypted ingestion objects."""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any, Callable

from src.cryptic_policy.policy import verify_policy_ledger


class CCPPSentinel:
    """Read-only CCPP auditor; missing evidence is HOLD, corruption is ALERT."""

    def __init__(self, ledger_path: str | Path, *, vault_dir: str | Path | None = None,
                 clock: Callable[[], float] = time.time):
        self.ledger_path = Path(ledger_path).expanduser()
        self.vault_dir = Path(vault_dir).expanduser() if vault_dir is not None else None
        if not callable(clock):
            raise ValueError("sentinel_clock_invalid")
        self.clock = clock

    def audit(self) -> dict[str, Any]:
        if self.ledger_path.is_symlink() or not self.ledger_path.is_file():
            return {"status": "HOLD", "valid": False, "records": 0,
                    "findings": ["receipt_ledger_missing_or_unsafe"]}
        ledger = verify_policy_ledger(self.ledger_path)
        if ledger.get("valid") is not True:
            return {"status": "ALERT", "valid": False,
                    "records": ledger.get("records", 0),
                    "findings": ["receipt_chain_invalid"],
                    "ledger": ledger}
        findings: list[str] = []
        checked_objects = 0
        try:
            with self.ledger_path.open("rb") as stream:
                for line_number, raw in enumerate(stream, 1):
                    row = json.loads(raw[:-1].decode("utf-8"))
                    event = row["event"]
                    schema = event.get("schema")
                    protected_schemas = {
                        "CRYPTIC-CCPP-MINING-ADMISSION/1",
                        "CRYPTIC-CCPP-POOL-ADMISSION/1",
                        "CRYPTIC-CCPP-INGESTION-OBJECT/1",
                    }
                    if schema in protected_schemas and (
                        event.get("consent_granted") is not True
                        or event.get("authorized") is not True
                    ):
                        findings.append(f"unauthorized_event:{line_number}")
                    if schema == "CRYPTIC-CCPP-MINING-ADMISSION/1":
                        if event.get("receipt_verified") is not True:
                            findings.append(f"unverified_mining_receipt:{line_number}")
                    elif schema == "CRYPTIC-CCPP-POOL-ADMISSION/1":
                        proof_hash = event.get("proof_hash")
                        if (not isinstance(proof_hash, str) or len(proof_hash) != 64
                                or any(char not in "0123456789abcdef" for char in proof_hash)
                                or not isinstance(event.get("share_id"), str)
                                or not event.get("share_id")
                                or event.get("authorized") is not True):
                            findings.append(f"invalid_pool_admission:{line_number}")
                    elif schema == "CRYPTIC-CCPP-INGESTION-OBJECT/1":
                        if self.vault_dir is None:
                            findings.append(f"vault_not_configured:{line_number}")
                            continue
                        name = event.get("object_path")
                        object_hash = event.get("object_sha256")
                        if (not isinstance(name, str) or Path(name).name != name
                                or not name.endswith(".ccpp.json")
                                or not isinstance(object_hash, str) or len(object_hash) != 64
                                or any(char not in "0123456789abcdef" for char in object_hash)):
                            findings.append(f"unsafe_vault_path:{line_number}")
                            continue
                        obj = self.vault_dir / name
                        if obj.is_symlink() or not obj.is_file():
                            findings.append(f"vault_object_missing:{line_number}")
                            continue
                        raw_object = obj.read_bytes()
                        if hashlib.sha256(raw_object).hexdigest() != event.get("object_sha256"):
                            findings.append(f"vault_object_hash_mismatch:{line_number}")
                            continue
                        envelope = json.loads(raw_object.decode("utf-8"))
                        if (envelope.get("schema") != "CRYPTIC-CCPP-ENVELOPE/1"
                                or envelope.get("object_id") != event.get("object_id")
                                or not isinstance(envelope.get("segments"), list)
                                or not envelope["segments"]):
                            findings.append(f"vault_envelope_invalid:{line_number}")
                            continue
                        checked_objects += 1
        except Exception as exc:
            return {"status": "ALERT", "valid": False,
                    "records": ledger.get("records", 0),
                    "findings": ["sentinel_audit_error:" + type(exc).__name__],
                    "ledger": ledger}
        return {
            "status": "ALERT" if findings else "PASS",
            "valid": not findings,
            "records": ledger.get("records", 0),
            "checked_objects": checked_objects,
            "tail_hash": ledger.get("tail_hash"),
            "findings": findings,
            "audited_at": int(self.clock()),
        }
