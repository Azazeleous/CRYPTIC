"""Append-only, hash-chained tenant service event ledger for CRYPTIC."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from pathlib import Path
from threading import RLock
from typing import Any, Mapping

ZERO_HASH = "0" * 64
EVENT_TYPE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


class TenantLedgerError(ValueError):
    """Tenant event persistence or integrity verification failed."""


def _canonical(value: Mapping[str, Any]) -> bytes:
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise TenantLedgerError("event_canonicalization_failed") from exc


def _connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=10.0, isolation_level=None)
    conn.execute("PRAGMA busy_timeout=10000")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    return conn


class TenantEventLedger:
    """Durable append-only audit journal for tenant lease/QoS lifecycle events.

    Hash chaining detects edits and reordering within the retained event rows.
    Detecting tail truncation requires an independently retained head checkpoint;
    SQLite triggers are defense-in-depth, not protection from a privileged
    filesystem/database administrator.
    """

    def __init__(self, database: str | os.PathLike[str]):
        path = Path(database).expanduser()
        if str(path) == ":memory:":
            raise TenantLedgerError("persistent_database_required")
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() and path.is_symlink():
            raise TenantLedgerError("database_symlink_forbidden")
        self.database = str(path)
        self._lock = RLock()
        conn = _connect(self.database)
        try:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS tenant_events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    event_json BLOB NOT NULL,
                    previous_hash TEXT NOT NULL CHECK(length(previous_hash)=64),
                    event_hash TEXT NOT NULL UNIQUE CHECK(length(event_hash)=64)
                );
                CREATE TRIGGER IF NOT EXISTS tenant_events_no_update
                  BEFORE UPDATE ON tenant_events
                  BEGIN SELECT RAISE(ABORT,'tenant_event_immutable'); END;
                CREATE TRIGGER IF NOT EXISTS tenant_events_no_delete
                  BEFORE DELETE ON tenant_events
                  BEGIN SELECT RAISE(ABORT,'tenant_event_immutable'); END;
            """)
        finally:
            conn.close()
        try:
            os.chmod(self.database, 0o600)
        except OSError as exc:
            raise TenantLedgerError("database_permissions_failed") from exc

    def append(self, event_type: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(event_type, str) or not EVENT_TYPE.fullmatch(event_type):
            raise TenantLedgerError("event_type_invalid")
        if not isinstance(payload, Mapping):
            raise TenantLedgerError("event_payload_invalid")
        event = {
            "schema": "CRYPTIC-TENANT-EVENT/1",
            "event_type": event_type,
            "payload": dict(payload),
        }
        raw = _canonical(event)
        with self._lock:
            conn = _connect(self.database)
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT sequence,event_hash FROM tenant_events ORDER BY sequence DESC LIMIT 1"
                ).fetchone()
                previous_hash = row[1] if row else ZERO_HASH
                event_hash = hashlib.sha256(
                    bytes.fromhex(previous_hash) + raw
                ).hexdigest()
                cursor = conn.execute(
                    "INSERT INTO tenant_events(event_type,event_json,previous_hash,event_hash) "
                    "VALUES(?,?,?,?)",
                    (event_type, raw, previous_hash, event_hash),
                )
                sequence = cursor.lastrowid
                conn.execute("COMMIT")
                return {
                    "appended": True, "sequence": sequence,
                    "event_hash": event_hash, "previous_hash": previous_hash,
                }
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def verify(self) -> dict[str, Any]:
        conn = _connect(self.database)
        try:
            with self._lock:
                rows = conn.execute(
                    "SELECT sequence,event_type,event_json,previous_hash,event_hash "
                    "FROM tenant_events ORDER BY sequence"
                ).fetchall()
        finally:
            conn.close()
        previous_hash = ZERO_HASH
        expected_sequence = 1
        for sequence, event_type, raw, stored_previous, stored_hash in rows:
            if (sequence != expected_sequence or stored_previous != previous_hash
                    or not isinstance(stored_hash, str) or not HEX64.fullmatch(stored_hash)
                    or not isinstance(stored_previous, str) or not HEX64.fullmatch(stored_previous)):
                return {
                    "valid": False, "reason": "sequence_or_previous_hash_mismatch",
                    "verified_events": expected_sequence - 1,
                    "head_hash": previous_hash,
                }
            try:
                event = json.loads(bytes(raw).decode("ascii"))
                canonical = _canonical(event)
            except Exception:
                return {
                    "valid": False, "reason": "event_encoding_invalid",
                    "verified_events": expected_sequence - 1,
                    "head_hash": previous_hash,
                }
            if (not isinstance(event, dict) or canonical != bytes(raw)
                    or event.get("schema") != "CRYPTIC-TENANT-EVENT/1"
                    or event.get("event_type") != event_type
                    or not EVENT_TYPE.fullmatch(event_type)):
                return {
                    "valid": False, "reason": "event_content_mismatch",
                    "verified_events": expected_sequence - 1,
                    "head_hash": previous_hash,
                }
            calculated = hashlib.sha256(
                bytes.fromhex(previous_hash) + canonical
            ).hexdigest()
            if calculated != stored_hash:
                return {
                    "valid": False, "reason": "event_hash_mismatch",
                    "verified_events": expected_sequence - 1,
                    "head_hash": previous_hash,
                }
            previous_hash = stored_hash
            expected_sequence += 1
        return {
            "valid": True, "reason": "ok", "verified_events": len(rows),
            "head_hash": previous_hash,
        }

    def events(self) -> list[dict[str, Any]]:
        conn = _connect(self.database)
        try:
            with self._lock:
                rows = conn.execute(
                    "SELECT sequence,event_type,event_json,previous_hash,event_hash "
                    "FROM tenant_events ORDER BY sequence"
                ).fetchall()
        finally:
            conn.close()
        result = []
        for sequence, event_type, raw, previous_hash, event_hash in rows:
            result.append({
                "sequence": sequence, "event_type": event_type,
                "event": json.loads(bytes(raw).decode("ascii")),
                "previous_hash": previous_hash, "event_hash": event_hash,
            })
        return result
