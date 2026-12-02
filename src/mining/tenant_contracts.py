"""Signed, durable tenant contract authority for CRYPTIC model leasing.

Contracts are Ed25519-signed by an externally provisioned key. SQLite stores the
signed document and lifecycle state; the existing tenant event table receives
contract events in the same transaction. On restart, the authority verifies the
event chain and every active contract before restoring scheduler leases.

This is a single-process authority. Multi-process admission still requires a
shared transactional allocator and must remain feature-gated.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from dataclasses import asdict, dataclass
from pathlib import Path
from threading import RLock
from typing import Any, Mapping

from .tenant_ledger import TenantEventLedger, TenantLedgerError, ZERO_HASH
from .tenant_qos import (
    AssistanceReason,
    AssistanceEnvelope,
    Admission,
    TenantLease,
    TenantQoSError,
    TenantQoSScheduler,
    Workload,
)


class TenantContractError(ValueError):
    """A signed tenant contract failed validation, persistence, or recovery."""


def _canonical(value: Mapping[str, Any]) -> bytes:
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise TenantContractError("contract_canonicalization_failed") from exc


def _b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
    if not isinstance(value, str) or not value or len(value) > 256:
        raise TenantContractError("contract_signature_encoding_invalid")
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except Exception as exc:
        raise TenantContractError("contract_signature_encoding_invalid") from exc


def _connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=10.0, isolation_level=None)
    conn.execute("PRAGMA busy_timeout=10000")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    return conn


@contextmanager
def _managed_connection(path: str):
    conn = _connect(path)
    try:
        yield conn
    finally:
        conn.close()


class Ed25519ContractKeyring:
    """Ed25519 keyring; private keys are injected and never persisted here."""

    def __init__(
        self,
        *,
        public_keys: Mapping[str, Any],
        private_keys: Mapping[str, Any] | None = None,
    ) -> None:
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PrivateKey, Ed25519PublicKey,
            )
            from cryptography.exceptions import InvalidSignature
        except ImportError as exc:
            raise TenantContractError("cryptography_dependency_required") from exc

        self._private_type = Ed25519PrivateKey
        self._public_type = Ed25519PublicKey
        self._invalid_signature = InvalidSignature
        self._public: dict[str, Any] = {}
        self._private: dict[str, Any] = {}

        for key_id, key in (public_keys or {}).items():
            self._validate_key_id(key_id)
            if isinstance(key, bytes):
                key = Ed25519PublicKey.from_public_bytes(key)
            if not isinstance(key, Ed25519PublicKey):
                raise TenantContractError("contract_public_key_invalid")
            self._public[key_id] = key

        for key_id, key in (private_keys or {}).items():
            self._validate_key_id(key_id)
            if isinstance(key, bytes):
                key = Ed25519PrivateKey.from_private_bytes(key)
            if not isinstance(key, Ed25519PrivateKey):
                raise TenantContractError("contract_private_key_invalid")
            self._private[key_id] = key
            derived = key.public_key()
            existing = self._public.get(key_id)
            if existing is not None:
                from cryptography.hazmat.primitives import serialization
                left = existing.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
                right = derived.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
                if left != right:
                    raise TenantContractError("contract_keypair_mismatch")
            else:
                self._public[key_id] = derived

    @staticmethod
    def _validate_key_id(key_id: Any) -> None:
        if not isinstance(key_id, str) or not key_id or len(key_id) > 128:
            raise TenantContractError("contract_key_id_invalid")

    def sign(self, payload: Mapping[str, Any], *, key_id: str) -> dict[str, Any]:
        self._validate_key_id(key_id)
        private = self._private.get(key_id)
        if private is None:
            raise TenantContractError("contract_signing_key_unavailable")
        raw = _canonical(dict(payload))
        return {
            "payload": dict(payload),
            "signature": _b64url_encode(private.sign(raw)),
        }

    def verify(self, envelope: Mapping[str, Any]) -> bool:
        if not isinstance(envelope, Mapping) or set(envelope) != {"payload", "signature"}:
            return False
        payload = envelope.get("payload")
        signature = envelope.get("signature")
        if not isinstance(payload, Mapping) or not isinstance(signature, str):
            return False
        key_id = payload.get("key_id")
        if not isinstance(key_id, str):
            return False
        public = self._public.get(key_id)
        if public is None:
            return False
        try:
            public.verify(_b64url_decode(signature), _canonical(dict(payload)))
            return True
        except (self._invalid_signature, TenantContractError, TypeError, ValueError):
            return False


@dataclass(frozen=True)
class TenantContractRecord:
    contract_id: str
    tenant_id: str
    lease_id: str
    model_id: str
    model_revision: str
    starts_at: int
    expires_at: int
    reserved_units: int
    burst_units: int
    max_concurrent_requests: int
    cryptic_assistance_enabled: bool
    assistance_units_per_request: int
    issued_at: int
    key_id: str


class TenantContractAuthority:
    """Persistent signed-contract authority wrapping a single-process QoS scheduler."""

    SCHEMA = "CRYPTIC-TENANT-CONTRACT/1"
    _PAYLOAD_FIELDS = frozenset({"schema", "contract_id", "key_id", "issued_at", "lease"})

    def __init__(
        self,
        database: str | os.PathLike[str],
        scheduler: TenantQoSScheduler,
        keyring: Ed25519ContractKeyring,
    ) -> None:
        path = Path(database).expanduser()
        if str(path) == ":memory:":
            raise TenantContractError("persistent_database_required")
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() and path.is_symlink():
            raise TenantContractError("database_symlink_forbidden")
        self.database = str(path.resolve())
        self.scheduler = scheduler
        self.keyring = keyring
        self.ledger = TenantEventLedger(self.database)
        self._lock = RLock()
        try:
            self.scheduler.set_event_sink(self.ledger.append)
        except TenantQoSError as exc:
            raise TenantContractError("scheduler_event_sink_must_be_unconfigured") from exc

        with _managed_connection(self.database) as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS tenant_contracts (
                    contract_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    lease_id TEXT NOT NULL UNIQUE,
                    key_id TEXT NOT NULL,
                    contract_json BLOB NOT NULL,
                    signature TEXT NOT NULL,
                    contract_digest TEXT NOT NULL CHECK(length(contract_digest)=64),
                    status TEXT NOT NULL CHECK(status IN ('ACTIVE','REVOKED')),
                    issued_at INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS tenant_contracts_tenant_status
                  ON tenant_contracts(tenant_id,status);
                CREATE TABLE IF NOT EXISTS tenant_usage (
                    usage_id TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL,
                    contract_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    model_id TEXT NOT NULL,
                    model_revision TEXT NOT NULL,
                    input_tokens INTEGER NOT NULL CHECK(input_tokens >= 0),
                    output_tokens INTEGER NOT NULL CHECK(output_tokens >= 0),
                    latency_ms INTEGER NOT NULL CHECK(latency_ms >= 0),
                    bytes_in INTEGER NOT NULL CHECK(bytes_in >= 0),
                    bytes_out INTEGER NOT NULL CHECK(bytes_out >= 0),
                    status TEXT NOT NULL CHECK(status IN ('succeeded','failed','timed_out')),
                    error_code TEXT,
                    prompt_sha256 TEXT NOT NULL CHECK(length(prompt_sha256)=64),
                    contract_digest TEXT NOT NULL CHECK(length(contract_digest)=64),
                    created_at TEXT NOT NULL,
                    UNIQUE(tenant_id,request_id)
                );
                CREATE INDEX IF NOT EXISTS tenant_usage_tenant_created
                  ON tenant_usage(tenant_id,created_at);
                CREATE TABLE IF NOT EXISTS tenant_requests (
                    request_id TEXT NOT NULL,
                    contract_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    model_id TEXT NOT NULL,
                    model_revision TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN
                      ('IN_PROGRESS','SUCCEEDED','FAILED','REJECTED','ABANDONED')),
                    error_code TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY(tenant_id,request_id)
                );
                CREATE INDEX IF NOT EXISTS tenant_requests_status
                  ON tenant_requests(status,created_at);
            """)
            active_contracts = conn.execute(
                "SELECT COUNT(*) FROM tenant_contracts WHERE status='ACTIVE'"
            ).fetchone()[0]
            pending_requests = conn.execute(
                "SELECT COUNT(*) FROM tenant_requests WHERE status='IN_PROGRESS'"
            ).fetchone()[0]
            self._needs_recovery = active_contracts > 0 or pending_requests > 0
        try:
            os.chmod(self.database, 0o600)
        except OSError as exc:
            raise TenantContractError("database_permissions_failed") from exc

    @staticmethod
    def _validate_identifier(value: Any, field: str, limit: int = 128) -> str:
        if (
            not isinstance(value, str) or not value or len(value.encode("utf-8")) > limit
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
        ):
            raise TenantContractError(field + "_invalid")
        return value

    def _payload(self, contract_id: str, lease: TenantLease, issued_at: int, key_id: str) -> dict[str, Any]:
        self._validate_identifier(contract_id, "contract_id")
        self._validate_identifier(key_id, "key_id")
        if isinstance(issued_at, bool) or not isinstance(issued_at, int) or issued_at < 0:
            raise TenantContractError("issued_at_invalid")
        lease.validate()
        return {
            "schema": self.SCHEMA,
            "contract_id": contract_id,
            "key_id": key_id,
            "issued_at": issued_at,
            "lease": asdict(lease),
        }

    def issue_contract(
        self, contract_id: str, lease: TenantLease, *,
        issued_at: int, key_id: str,
    ) -> dict[str, Any]:
        """Create a signed contract envelope using an injected Ed25519 private key."""
        payload = self._payload(contract_id, lease, issued_at, key_id)
        return self.keyring.sign(payload, key_id=key_id)

    def _parse_envelope(self, envelope: Mapping[str, Any]) -> tuple[dict[str, Any], TenantLease, str]:
        if not self.keyring.verify(envelope):
            raise TenantContractError("contract_signature_invalid")
        payload = dict(envelope["payload"])
        if set(payload) != self._PAYLOAD_FIELDS or payload.get("schema") != self.SCHEMA:
            raise TenantContractError("contract_schema_invalid")
        contract_id = self._validate_identifier(payload.get("contract_id"), "contract_id")
        key_id = self._validate_identifier(payload.get("key_id"), "key_id")
        issued_at = payload.get("issued_at")
        if isinstance(issued_at, bool) or not isinstance(issued_at, int) or issued_at < 0:
            raise TenantContractError("issued_at_invalid")
        lease_data = payload.get("lease")
        if not isinstance(lease_data, dict):
            raise TenantContractError("contract_lease_invalid")
        try:
            lease = TenantLease(**lease_data)
        except (TypeError, ValueError) as exc:
            raise TenantContractError("contract_lease_invalid") from exc
        lease.validate()
        return payload, lease, contract_id

    def _append_event_tx(
        self, conn: sqlite3.Connection, event_type: str, payload: Mapping[str, Any]
    ) -> dict[str, Any]:
        event = {
            "schema": "CRYPTIC-TENANT-EVENT/1",
            "event_type": event_type,
            "payload": dict(payload),
        }
        raw = _canonical(event)
        row = conn.execute(
            "SELECT sequence,event_hash FROM tenant_events ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        previous_hash = row[1] if row else ZERO_HASH
        event_hash = hashlib.sha256(bytes.fromhex(previous_hash) + raw).hexdigest()
        cursor = conn.execute(
            "INSERT INTO tenant_events(event_type,event_json,previous_hash,event_hash) VALUES(?,?,?,?)",
            (event_type, raw, previous_hash, event_hash),
        )
        return {
            "sequence": cursor.lastrowid,
            "event_hash": event_hash,
            "previous_hash": previous_hash,
        }

    def register_signed_contract(self, envelope: Mapping[str, Any]) -> dict[str, Any]:
        payload, lease, contract_id = self._parse_envelope(envelope)
        signature = str(envelope["signature"])
        canonical = _canonical(payload)
        digest = hashlib.sha256(canonical).hexdigest()
        now = datetime.now(timezone.utc).isoformat()

        with self._lock:
            if self._needs_recovery:
                raise TenantContractError("tenant_contract_recovery_required")
            conn = _connect(self.database)
            registered_in_scheduler = False
            try:
                conn.execute("BEGIN IMMEDIATE")
                existing = conn.execute(
                    "SELECT contract_json,signature,status FROM tenant_contracts WHERE contract_id=?",
                    (contract_id,),
                ).fetchone()
                if existing:
                    conn.execute("ROLLBACK")
                    if bytes(existing[0]) == canonical and existing[1] == signature and existing[2] == "ACTIVE":
                        return {"registered": True, "replayed": True, "contract_id": contract_id}
                    raise TenantContractError("contract_id_conflict_or_revoked")
                registration = self.scheduler.register_lease(lease, record_event=False)
                registered_in_scheduler = not registration["replayed"]
                conn.execute(
                    """INSERT INTO tenant_contracts
                       (contract_id,tenant_id,lease_id,key_id,contract_json,signature,
                        contract_digest,status,issued_at,created_at,updated_at)
                       VALUES(?,?,?,?,?,?,?,'ACTIVE',?,?,?)""",
                    (
                        contract_id, lease.tenant_id, lease.lease_id, payload["key_id"],
                        canonical, signature, digest, payload["issued_at"], now, now,
                    ),
                )
                self._append_event_tx(conn, "tenant_contract_registered", {
                    "contract_id": contract_id, "tenant_id": lease.tenant_id,
                    "lease_id": lease.lease_id, "model_id": lease.model_id,
                    "model_revision": lease.model_revision, "contract_digest": digest,
                    "key_id": payload["key_id"],
                })
                conn.execute("COMMIT")
                return {
                    "registered": True, "replayed": False,
                    "contract_id": contract_id, "lease_id": lease.lease_id,
                    "contract_digest": digest,
                }
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                if registered_in_scheduler:
                    self.scheduler.revoke_lease(lease.lease_id, record_event=False)
                raise
            finally:
                conn.close()

    def _load_contract(self, contract_id: str) -> tuple[dict[str, Any], TenantLease, str, str]:
        with _managed_connection(self.database) as conn:
            row = conn.execute(
                "SELECT contract_json,signature,status,contract_digest FROM tenant_contracts WHERE contract_id=?",
                (contract_id,),
            ).fetchone()
        if not row:
            raise TenantContractError("contract_not_found")
        canonical, signature, status, stored_digest = bytes(row[0]), str(row[1]), str(row[2]), str(row[3])
        if hashlib.sha256(canonical).hexdigest() != stored_digest:
            raise TenantContractError("stored_contract_digest_mismatch")
        try:
            payload = json.loads(canonical.decode("ascii"))
        except Exception as exc:
            raise TenantContractError("stored_contract_encoding_invalid") from exc
        envelope = {"payload": payload, "signature": signature}
        if not self.keyring.verify(envelope) or _canonical(payload) != canonical:
            raise TenantContractError("stored_contract_signature_invalid")
        _, lease, parsed_id = self._parse_envelope(envelope)
        if parsed_id != contract_id:
            raise TenantContractError("stored_contract_identity_mismatch")
        return payload, lease, status, signature

    def revoke_contract(self, contract_id: str) -> dict[str, Any]:
        self._validate_identifier(contract_id, "contract_id")
        with self._lock:
            if self._needs_recovery:
                raise TenantContractError("tenant_contract_recovery_required")
            payload, lease, status, _ = self._load_contract(contract_id)
            if status == "REVOKED":
                return {"revoked": True, "replayed": True, "contract_id": contract_id}
            if status != "ACTIVE":
                raise TenantContractError("contract_state_invalid")
            self.scheduler.revoke_lease(lease.lease_id, record_event=False)
            conn = _connect(self.database)
            try:
                conn.execute("BEGIN IMMEDIATE")
                now = datetime.now(timezone.utc).isoformat()
                updated = conn.execute(
                    "UPDATE tenant_contracts SET status='REVOKED',updated_at=? WHERE contract_id=? AND status='ACTIVE'",
                    (now, contract_id),
                ).rowcount
                if updated != 1:
                    raise TenantContractError("contract_state_conflict")
                self._append_event_tx(conn, "tenant_contract_revoked", {
                    "contract_id": contract_id, "tenant_id": lease.tenant_id,
                    "lease_id": lease.lease_id, "contract_digest": hashlib.sha256(_canonical(payload)).hexdigest(),
                })
                conn.execute("COMMIT")
                return {"revoked": True, "replayed": False, "contract_id": contract_id}
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                self.scheduler.restore_lease(lease)
                raise
            finally:
                conn.close()

    def admit(self, workload: Workload) -> Admission:
        with self._lock:
            if self._needs_recovery:
                raise TenantContractError("tenant_contract_recovery_required")
            return self.scheduler.admit(workload)

    def release(self, request_id: str) -> dict[str, Any]:
        with self._lock:
            if self._needs_recovery:
                raise TenantContractError("tenant_contract_recovery_required")
            return self.scheduler.release(request_id)

    def request_assistance(
        self, workload: Workload, *, reason: AssistanceReason,
        operation: str, issued_at: int,
    ) -> AssistanceEnvelope:
        with self._lock:
            if self._needs_recovery:
                raise TenantContractError("tenant_contract_recovery_required")
            return self.scheduler.request_assistance(
                workload, reason=reason, operation=operation, issued_at=issued_at,
            )

    def resolve_contract(self, tenant_id: str, model_id: str, *, now: int) -> dict[str, Any]:
        """Resolve exactly one active, signed tenant lease for an inference request."""
        self._validate_identifier(tenant_id, "tenant_id")
        self._validate_identifier(model_id, "model_id")
        if isinstance(now, bool) or not isinstance(now, int) or now < 0:
            raise TenantContractError("clock_invalid")
        with self._lock:
            if self._needs_recovery:
                raise TenantContractError("tenant_contract_recovery_required")
            with _managed_connection(self.database) as conn:
                rows = conn.execute(
                    """SELECT contract_id,contract_json,signature,contract_digest
                       FROM tenant_contracts
                       WHERE tenant_id=? AND status='ACTIVE'""",
                    (tenant_id,),
                ).fetchall()
            matches = []
            for contract_id, raw, signature, digest in rows:
                canonical = bytes(raw)
                try:
                    payload = json.loads(canonical.decode("ascii"))
                except Exception as exc:
                    raise TenantContractError("stored_contract_encoding_invalid") from exc
                envelope = {"payload": payload, "signature": signature}
                if not self.keyring.verify(envelope) or _canonical(payload) != canonical:
                    raise TenantContractError("stored_contract_signature_invalid")
                actual_digest = hashlib.sha256(canonical).hexdigest()
                if actual_digest != str(digest):
                    raise TenantContractError("stored_contract_digest_mismatch")
                _, lease, parsed_id = self._parse_envelope(envelope)
                if parsed_id != contract_id or lease.tenant_id != tenant_id or lease.model_id != model_id:
                    raise TenantContractError("stored_contract_identity_mismatch")
                if lease.starts_at <= now < lease.expires_at:
                    matches.append((contract_id, lease, actual_digest))
            if not matches:
                raise TenantContractError("active_model_contract_not_found")
            if len(matches) != 1:
                raise TenantContractError("active_model_contract_ambiguous")
            contract_id, lease, digest = matches[0]
            return {
                "contract_id": contract_id,
                "contract_digest": digest,
                "lease": asdict(lease),
            }

    def claim_request(
        self, *, request_id: str, contract_id: str, tenant_id: str,
        model_id: str, model_revision: str,
    ) -> dict[str, Any]:
        """Permanently reserve an idempotency key before model execution."""
        for field, value in (
            ("request_id", request_id), ("contract_id", contract_id),
            ("tenant_id", tenant_id), ("model_id", model_id),
            ("model_revision", model_revision),
        ):
            self._validate_identifier(value, field)
        with self._lock:
            if self._needs_recovery:
                raise TenantContractError("tenant_contract_recovery_required")
            _, lease, status, _ = self._load_contract(contract_id)
            if status != "ACTIVE" or (
                lease.tenant_id, lease.model_id, lease.model_revision
            ) != (tenant_id, model_id, model_revision):
                raise TenantContractError("request_contract_scope_mismatch")
            now = datetime.now(timezone.utc).isoformat()
            conn = _connect(self.database)
            try:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.execute(
                        """INSERT INTO tenant_requests
                           (request_id,contract_id,tenant_id,model_id,model_revision,
                            status,error_code,created_at,updated_at)
                           VALUES(?,?,?,?,?,'IN_PROGRESS',NULL,?,?)""",
                        (request_id, contract_id, tenant_id, model_id, model_revision, now, now),
                    )
                except sqlite3.IntegrityError as exc:
                    raise TenantContractError("request_id_replayed") from exc
                self._append_event_tx(conn, "tenant_request_claimed", {
                    "request_id": request_id, "contract_id": contract_id,
                    "tenant_id": tenant_id, "model_id": model_id,
                    "model_revision": model_revision,
                })
                conn.execute("COMMIT")
                return {"claimed": True, "request_id": request_id, "status": "IN_PROGRESS"}
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def finish_request(
        self, request_id: str, *, tenant_id: str, status: str,
        error_code: str | None = None,
    ) -> dict[str, Any]:
        if status not in {"REJECTED", "ABANDONED"}:
            raise TenantContractError("request_terminal_status_invalid")
        self._validate_identifier(request_id, "request_id")
        self._validate_identifier(tenant_id, "tenant_id")
        if error_code is not None:
            self._validate_identifier(error_code, "error_code", limit=120)
        with self._lock:
            if self._needs_recovery:
                raise TenantContractError("tenant_contract_recovery_required")
            conn = _connect(self.database)
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT status,contract_id,tenant_id,model_id FROM tenant_requests WHERE request_id=? AND tenant_id=?",
                    (request_id, tenant_id),
                ).fetchone()
                if row is None:
                    raise TenantContractError("request_not_found")
                if row[0] == status:
                    conn.execute("ROLLBACK")
                    return {"finished": True, "replayed": True, "request_id": request_id}
                if row[0] != "IN_PROGRESS":
                    raise TenantContractError("request_already_terminal")
                now = datetime.now(timezone.utc).isoformat()
                conn.execute(
                    "UPDATE tenant_requests SET status=?,error_code=?,updated_at=? WHERE request_id=? AND tenant_id=?",
                    (status, error_code, now, request_id, tenant_id),
                )
                event_type = "tenant_request_rejected" if status == "REJECTED" else "tenant_request_abandoned"
                self._append_event_tx(conn, event_type, {
                    "request_id": request_id, "contract_id": row[1],
                    "tenant_id": row[2], "model_id": row[3],
                    "status": status, "error_code": error_code,
                })
                conn.execute("COMMIT")
                return {"finished": True, "replayed": False, "request_id": request_id}
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def record_usage(
        self, *, contract_id: str, request_id: str, tenant_id: str,
        model_id: str, model_revision: str, input_tokens: int,
        output_tokens: int, latency_ms: int, bytes_in: int, bytes_out: int,
        status: str, prompt_sha256: str, error_code: str | None = None,
    ) -> dict[str, Any]:
        """Persist one idempotent, prompt-redacted usage receipt and ledger event."""
        for field, value in (
            ("contract_id", contract_id), ("request_id", request_id),
            ("tenant_id", tenant_id), ("model_id", model_id),
            ("model_revision", model_revision),
        ):
            self._validate_identifier(value, field)
        for field, value in (
            ("input_tokens", input_tokens), ("output_tokens", output_tokens),
            ("latency_ms", latency_ms), ("bytes_in", bytes_in), ("bytes_out", bytes_out),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise TenantContractError(field + "_invalid")
        if not isinstance(status, str) or status not in {"succeeded", "failed", "timed_out"}:
            raise TenantContractError("usage_status_invalid")
        if not isinstance(prompt_sha256, str) or len(prompt_sha256) != 64 or any(
            ch not in "0123456789abcdef" for ch in prompt_sha256
        ):
            raise TenantContractError("prompt_sha256_invalid")
        if error_code is not None:
            self._validate_identifier(error_code, "error_code", limit=120)

        with self._lock:
            if self._needs_recovery:
                raise TenantContractError("tenant_contract_recovery_required")
            payload, lease, contract_status, _ = self._load_contract(contract_id)
            if contract_status != "ACTIVE":
                raise TenantContractError("contract_not_active")
            if (lease.tenant_id, lease.model_id, lease.model_revision) != (
                tenant_id, model_id, model_revision
            ):
                raise TenantContractError("usage_contract_scope_mismatch")
            digest = hashlib.sha256(_canonical(payload)).hexdigest()
            usage_id = hashlib.sha256(
                (contract_id + "\\x00" + request_id).encode("utf-8")
            ).hexdigest()
            now = datetime.now(timezone.utc).isoformat()
            values = (
                usage_id, request_id, contract_id, tenant_id, model_id, model_revision,
                input_tokens, output_tokens, latency_ms, bytes_in, bytes_out,
                status, error_code, prompt_sha256, digest, now,
            )
            conn = _connect(self.database)
            try:
                conn.execute("BEGIN IMMEDIATE")
                existing = conn.execute(
                    "SELECT usage_id,contract_id,tenant_id,model_id,model_revision,"
                    "input_tokens,output_tokens,latency_ms,bytes_in,bytes_out,status,"
                    "error_code,prompt_sha256,contract_digest FROM tenant_usage WHERE request_id=? AND tenant_id=?",
                    (request_id, tenant_id),
                ).fetchone()
                if existing:
                    expected = values[:1] + values[2:15]
                    if tuple(existing) == expected:
                        conn.execute("ROLLBACK")
                        return {"recorded": True, "replayed": True, "usage_id": usage_id}
                    raise TenantContractError("usage_request_id_conflict")
                request = conn.execute(
                    "SELECT status,contract_id,tenant_id,model_id,model_revision "
                    "FROM tenant_requests WHERE request_id=? AND tenant_id=?",
                    (request_id, tenant_id),
                ).fetchone()
                if request is None or request[0] != "IN_PROGRESS":
                    raise TenantContractError("request_not_in_progress")
                if tuple(request[1:]) != (contract_id, tenant_id, model_id, model_revision):
                    raise TenantContractError("usage_request_scope_mismatch")
                conn.execute(
                    """INSERT INTO tenant_usage
                       (usage_id,request_id,contract_id,tenant_id,model_id,model_revision,
                        input_tokens,output_tokens,latency_ms,bytes_in,bytes_out,status,
                        error_code,prompt_sha256,contract_digest,created_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    values,
                )
                conn.execute(
                    "UPDATE tenant_requests SET status=?,updated_at=? WHERE request_id=? AND tenant_id=? AND status='IN_PROGRESS'",
                    ("SUCCEEDED" if status == "succeeded" else "FAILED", now, request_id, tenant_id),
                )
                self._append_event_tx(conn, "usage_recorded", {
                    "usage_id": usage_id, "request_id": request_id,
                    "contract_id": contract_id, "tenant_id": tenant_id,
                    "model_id": model_id, "model_revision": model_revision,
                    "input_tokens": input_tokens, "output_tokens": output_tokens,
                    "latency_ms": latency_ms, "bytes_in": bytes_in, "bytes_out": bytes_out,
                    "status": status, "error_code": error_code,
                    "prompt_sha256": prompt_sha256, "contract_digest": digest,
                    "created_at": now,
                })
                conn.execute("COMMIT")
                return {"recorded": True, "replayed": False, "usage_id": usage_id}
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def usage_records(self, tenant_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
        if self._needs_recovery:
            raise TenantContractError("tenant_contract_recovery_required")
        self._validate_identifier(tenant_id, "tenant_id")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise TenantContractError("usage_limit_invalid")
        with _managed_connection(self.database) as conn:
            rows = conn.execute(
                """SELECT usage_id,request_id,contract_id,tenant_id,model_id,model_revision,
                          input_tokens,output_tokens,latency_ms,bytes_in,bytes_out,status,
                          error_code,prompt_sha256,contract_digest,created_at
                   FROM tenant_usage WHERE tenant_id=? ORDER BY created_at DESC LIMIT ?""",
                (tenant_id, limit),
            ).fetchall()
        fields = (
            "usage_id", "request_id", "contract_id", "tenant_id", "model_id",
            "model_revision", "input_tokens", "output_tokens", "latency_ms",
            "bytes_in", "bytes_out", "status", "error_code", "prompt_sha256",
            "contract_digest", "created_at",
        )
        records = [dict(zip(fields, row)) for row in rows]
        ledger_result = self.ledger.verify()
        if not ledger_result["valid"]:
            raise TenantContractError("tenant_event_ledger_invalid:" + ledger_result["reason"])
        usage_events = {}
        for event_record in self.ledger.events():
            event = event_record["event"]
            if event.get("event_type") == "usage_recorded":
                payload = event.get("payload", {})
                if isinstance(payload, dict) and isinstance(payload.get("usage_id"), str):
                    usage_events[payload["usage_id"]] = payload
        for record in records:
            event = usage_events.get(record["usage_id"])
            if event is None:
                raise TenantContractError("usage_ledger_event_missing")
            for field in (
                "request_id", "contract_id", "tenant_id", "model_id", "model_revision",
                "input_tokens", "output_tokens", "latency_ms", "bytes_in", "bytes_out",
                "status", "error_code", "prompt_sha256", "contract_digest", "created_at",
            ):
                if event.get(field) != record[field]:
                    raise TenantContractError("usage_ledger_mismatch")
        return records

    def list_contracts(self, tenant_id: str | None = None) -> list[dict[str, Any]]:
        if self._needs_recovery:
            raise TenantContractError("tenant_contract_recovery_required")
        if tenant_id is not None:
            self._validate_identifier(tenant_id, "tenant_id")
        with _managed_connection(self.database) as conn:
            query = (
                "SELECT contract_id,tenant_id,lease_id,key_id,contract_json,contract_digest,"
                "status,issued_at,created_at,updated_at FROM tenant_contracts"
            )
            if tenant_id is None:
                rows = conn.execute(query + " ORDER BY issued_at,contract_id").fetchall()
            else:
                rows = conn.execute(
                    query + " WHERE tenant_id=? ORDER BY issued_at,contract_id",
                    (tenant_id,),
                ).fetchall()
        records = []
        for row in rows:
            payload, lease, status, _ = self._load_contract(row[0])
            if (
                lease.tenant_id != row[1]
                or lease.lease_id != row[2]
                or hashlib.sha256(_canonical(payload)).hexdigest() != row[5]
            ):
                raise TenantContractError("stored_contract_identity_or_digest_mismatch")
            records.append({
                "contract_id": row[0], "tenant_id": row[1], "lease_id": row[2],
                "key_id": row[3], "model_id": lease.model_id,
                "model_revision": lease.model_revision,
                "starts_at": lease.starts_at, "expires_at": lease.expires_at,
                "contract_digest": row[5], "status": status,
                "issued_at": row[7], "created_at": row[8], "updated_at": row[9],
            })
        return records

    def recover(self) -> dict[str, Any]:
        """Verify durable authority, restore active leases, and close orphaned work."""
        with self._lock:
            if self.scheduler.status()["registered_leases"] != 0:
                raise TenantContractError("scheduler_must_be_empty_before_recovery")
            ledger_result = self.ledger.verify()
            if not ledger_result["valid"]:
                raise TenantContractError("tenant_event_ledger_invalid:" + ledger_result["reason"])

            with _managed_connection(self.database) as conn:
                rows = conn.execute(
                    """SELECT contract_id,contract_json,signature,contract_digest FROM tenant_contracts
                       WHERE status='ACTIVE' ORDER BY issued_at,contract_id"""
                ).fetchall()

            contracts: list[tuple[str, TenantLease]] = []
            for contract_id, raw, signature, stored_digest in rows:
                canonical = bytes(raw)
                try:
                    payload = json.loads(canonical.decode("ascii"))
                except Exception as exc:
                    raise TenantContractError("stored_contract_encoding_invalid") from exc
                envelope = {"payload": payload, "signature": signature}
                if not self.keyring.verify(envelope) or _canonical(payload) != canonical:
                    raise TenantContractError("stored_contract_signature_invalid")
                if hashlib.sha256(canonical).hexdigest() != str(stored_digest):
                    raise TenantContractError("stored_contract_digest_mismatch")
                _, lease, parsed_id = self._parse_envelope(envelope)
                if parsed_id != contract_id:
                    raise TenantContractError("stored_contract_identity_mismatch")
                contracts.append((contract_id, lease))

            # Preflight the complete active lease set before changing the live scheduler.
            probe = TenantQoSScheduler(
                model_capacity_units=self.scheduler.model_capacity_units,
                cryptic_assistance_capacity_units=self.scheduler.cryptic_assistance_capacity_units,
            )
            for _, lease in contracts:
                probe.restore_lease(lease)

            restored: list[str] = []
            try:
                for _, lease in contracts:
                    self.scheduler.restore_lease(lease)
                    restored.append(lease.lease_id)
            except Exception as exc:
                for lease_id in reversed(restored):
                    self.scheduler.revoke_lease(lease_id, record_event=False)
                raise TenantContractError("tenant_lease_recovery_failed") from exc

            conn = _connect(self.database)
            try:
                conn.execute("BEGIN IMMEDIATE")
                pending_requests = conn.execute(
                    """SELECT request_id,contract_id,tenant_id,model_id,model_revision
                       FROM tenant_requests WHERE status='IN_PROGRESS'"""
                ).fetchall()
                now = datetime.now(timezone.utc).isoformat()
                for request_id, contract_id, tenant_id, model_id, model_revision in pending_requests:
                    conn.execute(
                        "UPDATE tenant_requests SET status='ABANDONED',error_code=?,updated_at=? "
                        "WHERE request_id=? AND tenant_id=? AND status='IN_PROGRESS'",
                        ("process_restart", now, request_id, tenant_id),
                    )
                    self._append_event_tx(conn, "tenant_request_abandoned_after_restart", {
                        "request_id": request_id, "contract_id": contract_id,
                        "tenant_id": tenant_id, "model_id": model_id,
                        "model_revision": model_revision, "reason": "process_restart",
                    })
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

            active_model: dict[str, Mapping[str, Any]] = {}
            active_assistance: dict[str, Mapping[str, Any]] = {}
            for record in self.ledger.events():
                event = record["event"]
                event_type = event.get("event_type")
                payload = event.get("payload", {})
                request_id = payload.get("request_id") if isinstance(payload, dict) else None
                if not isinstance(request_id, str):
                    continue
                if event_type == "workload_admitted":
                    active_model[request_id] = payload
                elif event_type in {"workload_released", "workload_recovered_after_restart"}:
                    active_model.pop(request_id, None)
                elif event_type == "assistance_issued":
                    active_assistance[request_id] = payload
                elif event_type in {"assistance_released", "assistance_recovered_after_restart"}:
                    active_assistance.pop(request_id, None)

            for request_id, payload in active_model.items():
                self.ledger.append("workload_recovered_after_restart", {
                    "request_id": request_id, "prior_admission": dict(payload),
                    "reason": "process_restart_releases_ephemeral_runtime_capacity",
                })
            for request_id, payload in active_assistance.items():
                self.ledger.append("assistance_recovered_after_restart", {
                    "request_id": request_id, "prior_envelope": dict(payload),
                    "reason": "process_restart_releases_ephemeral_assistance_capacity",
                })

            verified = self.ledger.verify()
            if not verified["valid"]:
                raise TenantContractError("tenant_event_ledger_invalid_after_recovery")
            self._needs_recovery = False
            return {
                "recovered": True,
                "active_contracts": len(contracts),
                "restored_lease_ids": restored,
                "abandoned_model_requests": len(active_model),
                "abandoned_assistance_requests": len(active_assistance),
                "ledger_head_hash": verified["head_hash"],
                "ledger_events": verified["verified_events"],
            }
