"""Durable append-only ledger for independently accepted pool shares."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from pathlib import Path
from typing import Any, Mapping

ZERO_HASH = "0" * 64
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX32 = re.compile(r"^[0-9a-f]{32}$")
DECIMAL_U64 = re.compile(r"^(0|[1-9][0-9]{0,19})$")
MAX_U64 = (1 << 64) - 1
MAX_SQLITE_INTEGER = (1 << 63) - 1
REQUIRED = {
    "accepted", "share_id", "network_id", "pool_id", "job_id",
    "worker_id", "proof_hash", "work_digest", "nonce", "accepted_at",
}


class PoolLedgerError(ValueError):
    """A pool share cannot be safely committed or the journal failed verification."""


def _canonical(value: Mapping[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def _connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=10.0, isolation_level=None)
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=10000")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    return conn


def _create_share_table(conn: sqlite3.Connection) -> None:
    conn.execute("""
        CREATE TABLE pool_shares(
          share_id TEXT PRIMARY KEY,
          network_id TEXT NOT NULL,
          pool_id TEXT NOT NULL,
          job_id TEXT NOT NULL,
          worker_id TEXT NOT NULL,
          proof_hash TEXT NOT NULL UNIQUE,
          work_digest TEXT NOT NULL,
          nonce TEXT NOT NULL CHECK(
            length(nonce) BETWEEN 1 AND 20 AND nonce NOT GLOB '*[^0-9]*'
          ),
          accepted_at INTEGER NOT NULL CHECK(accepted_at>=0),
          event_hash TEXT NOT NULL UNIQUE REFERENCES pool_events(event_hash)
        )
    """)


def _create_share_triggers(conn: sqlite3.Connection) -> None:
    conn.execute("""
        CREATE TRIGGER IF NOT EXISTS pool_shares_no_update
        BEFORE UPDATE ON pool_shares BEGIN
          SELECT RAISE(ABORT,'pool_share_immutable');
        END
    """)
    conn.execute("""
        CREATE TRIGGER IF NOT EXISTS pool_shares_no_delete
        BEFORE DELETE ON pool_shares BEGIN
          SELECT RAISE(ABORT,'pool_share_immutable');
        END
    """)


def _migrate_nonce_to_text(conn: sqlite3.Connection) -> None:
    columns = conn.execute("PRAGMA table_info(pool_shares)").fetchall()
    nonce_column = next((column for column in columns if column[1] == "nonce"), None)
    if nonce_column is None:
        raise PoolLedgerError("pool_share_nonce_column_missing")
    current_type = str(nonce_column[2]).upper()
    if current_type == "TEXT":
        return
    if current_type not in ("INTEGER", "INT", "NUMERIC"):
        raise PoolLedgerError("pool_share_nonce_schema_unsupported")

    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DROP TRIGGER IF EXISTS pool_shares_no_update")
        conn.execute("DROP TRIGGER IF EXISTS pool_shares_no_delete")
        conn.execute("ALTER TABLE pool_shares RENAME TO pool_shares_legacy_nonce")
        _create_share_table(conn)
        conn.execute("""
            INSERT INTO pool_shares(
              share_id,network_id,pool_id,job_id,worker_id,proof_hash,
              work_digest,nonce,accepted_at,event_hash
            )
            SELECT share_id,network_id,pool_id,job_id,worker_id,proof_hash,
                   work_digest,CAST(nonce AS TEXT),accepted_at,event_hash
            FROM pool_shares_legacy_nonce
        """)
        conn.execute("DROP TABLE pool_shares_legacy_nonce")
        _create_share_triggers(conn)
        violations = conn.execute("PRAGMA foreign_key_check").fetchall()
        if violations:
            raise PoolLedgerError("pool_share_nonce_migration_foreign_key_failure")
        conn.execute("COMMIT")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def _validate_text(record: Mapping[str, Any], key: str, maximum_bytes: int = 256) -> None:
    value = record[key]
    if not isinstance(value, str) or not value or len(value.encode("utf-8")) > maximum_bytes:
        raise PoolLedgerError(key + "_invalid")


def _parse_nonce_text(value: Any) -> int:
    if not isinstance(value, str) or not DECIMAL_U64.fullmatch(value):
        raise PoolLedgerError("persisted_nonce_invalid")
    nonce = int(value)
    if nonce > MAX_U64:
        raise PoolLedgerError("persisted_nonce_out_of_range")
    return nonce


class PoolShareLedger:
    """Persist verified shares with a hash-chained event journal and replay guard.

    This records accepted work, not transferable balances or external payouts.
    The API is append-only; filesystem/database administrators remain outside
    the protection provided by SQLite triggers and must protect backups.
    Nonces are stored as canonical decimal text so the full uint64 range is
    preserved despite SQLite's signed 64-bit INTEGER limit.
    """

    def __init__(self, database: str | os.PathLike[str]):
        path = Path(database).expanduser()
        if str(path) == ":memory:":
            raise PoolLedgerError("persistent_database_required")
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.is_symlink():
            raise PoolLedgerError("database_symlink_forbidden")
        self.database = str(path)
        with _connect(self.database) as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS pool_events(
                  event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                  event_type TEXT NOT NULL,
                  event_json BLOB NOT NULL,
                  previous_hash TEXT NOT NULL CHECK(length(previous_hash)=64),
                  event_hash TEXT NOT NULL UNIQUE CHECK(length(event_hash)=64)
                );
            """)
            if not conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='pool_shares'"
            ).fetchone():
                _create_share_table(conn)
            _create_share_triggers(conn)
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS pool_events_no_update
                BEFORE UPDATE ON pool_events BEGIN
                  SELECT RAISE(ABORT,'pool_event_immutable');
                END
            """)
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS pool_events_no_delete
                BEFORE DELETE ON pool_events BEGIN
                  SELECT RAISE(ABORT,'pool_event_immutable');
                END
            """)
            _migrate_nonce_to_text(conn)
        try:
            os.chmod(self.database, 0o600)
        except OSError as exc:
            raise PoolLedgerError("database_permissions_failed") from exc

    def record_accepted_share(self, share: Mapping[str, Any]) -> dict:
        if not isinstance(share, Mapping) or not REQUIRED.issubset(share) or share.get("accepted") is not True:
            raise PoolLedgerError("independently_verified_share_required")
        record = {key: share[key] for key in REQUIRED if key != "accepted"}
        for key in ("share_id", "network_id", "pool_id", "job_id", "worker_id"):
            _validate_text(record, key)
        if not HEX64.fullmatch(record["share_id"]):
            raise PoolLedgerError("share_id_invalid")
        if not HEX32.fullmatch(record["job_id"]):
            raise PoolLedgerError("job_id_invalid")
        for key in ("proof_hash", "work_digest"):
            if not isinstance(record[key], str) or not HEX64.fullmatch(record[key]):
                raise PoolLedgerError(key + "_invalid")

        nonce, accepted_at = record["nonce"], record["accepted_at"]
        if isinstance(nonce, bool) or not isinstance(nonce, int) or not 0 <= nonce <= MAX_U64:
            raise PoolLedgerError("nonce_invalid")
        if (isinstance(accepted_at, bool) or not isinstance(accepted_at, int)
                or not 0 <= accepted_at <= MAX_SQLITE_INTEGER):
            raise PoolLedgerError("accepted_at_invalid")

        conn = _connect(self.database)
        try:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute("""
                SELECT share_id,network_id,pool_id,job_id,worker_id,proof_hash,
                       work_digest,nonce,event_hash
                FROM pool_shares WHERE proof_hash=?
            """, (record["proof_hash"],)).fetchone()
            if existing is not None:
                expected = (
                    record["share_id"], record["network_id"], record["pool_id"],
                    record["job_id"], record["worker_id"], record["proof_hash"],
                    record["work_digest"], nonce,
                )
                if tuple(existing[:7]) + (_parse_nonce_text(existing[7]),) == expected:
                    conn.execute("COMMIT")
                    return {
                        "recorded": True, "replayed": True,
                        "event_hash": existing[8], "share_id": record["share_id"],
                    }
                raise PoolLedgerError("share_replay")

            row = conn.execute(
                "SELECT event_hash FROM pool_events ORDER BY event_id DESC LIMIT 1"
            ).fetchone()
            previous = row[0] if row else ZERO_HASH
            event = {"event_type": "pool.share.accepted", "share": record}
            encoded = _canonical(event)
            event_hash = hashlib.sha256(bytes.fromhex(previous) + encoded).hexdigest()
            conn.execute(
                "INSERT INTO pool_events(event_type,event_json,previous_hash,event_hash) VALUES(?,?,?,?)",
                ("pool.share.accepted", encoded, previous, event_hash),
            )
            conn.execute("""
                INSERT INTO pool_shares(
                  share_id,network_id,pool_id,job_id,worker_id,proof_hash,
                  work_digest,nonce,accepted_at,event_hash
                ) VALUES(?,?,?,?,?,?,?,?,?,?)
            """, (
                record["share_id"], record["network_id"], record["pool_id"],
                record["job_id"], record["worker_id"], record["proof_hash"],
                record["work_digest"], str(nonce), accepted_at, event_hash,
            ))
            conn.execute("COMMIT")
            return {"recorded": True, "event_hash": event_hash, "share_id": record["share_id"]}
        except PoolLedgerError:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        except sqlite3.IntegrityError as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise PoolLedgerError("share_replay_or_integrity_conflict") from exc
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def verify_chain(self) -> bool:
        """Verify event hashes, nonce encoding, and one-to-one share correspondence."""
        with _connect(self.database) as conn:
            events = conn.execute(
                "SELECT event_type,event_json,previous_hash,event_hash FROM pool_events ORDER BY event_id"
            ).fetchall()
            shares = conn.execute("""
                SELECT share_id,network_id,pool_id,job_id,worker_id,proof_hash,
                       work_digest,nonce,accepted_at,event_hash FROM pool_shares
            """).fetchall()
        if len(events) != len(shares):
            return False

        by_event = {}
        try:
            for row in shares:
                nonce = _parse_nonce_text(row[7])
                by_event[row[9]] = tuple(row[:7]) + (nonce,) + tuple(row[8:9])
        except PoolLedgerError:
            return False

        previous = ZERO_HASH
        required = REQUIRED - {"accepted"}
        for event_type, encoded, stored_previous, stored_hash in events:
            if not HEX64.fullmatch(stored_previous) or not HEX64.fullmatch(stored_hash):
                return False
            raw = bytes(encoded)
            if stored_previous != previous or hashlib.sha256(bytes.fromhex(previous) + raw).hexdigest() != stored_hash:
                return False
            try:
                event = json.loads(raw.decode("ascii"))
            except (UnicodeDecodeError, ValueError, TypeError):
                return False
            try:
                canonical_event = _canonical(event)
            except (TypeError, ValueError):
                return False
            if canonical_event != raw or not isinstance(event, dict) or set(event) != {"event_type", "share"}:
                return False
            if event_type != "pool.share.accepted" or event.get("event_type") != event_type:
                return False
            record = event.get("share")
            if not isinstance(record, dict) or set(record) != required:
                return False
            nonce = record.get("nonce")
            accepted_at = record.get("accepted_at")
            if isinstance(nonce, bool) or not isinstance(nonce, int) or not 0 <= nonce <= MAX_U64:
                return False
            if isinstance(accepted_at, bool) or not isinstance(accepted_at, int) or not 0 <= accepted_at <= MAX_SQLITE_INTEGER:
                return False
            row = by_event.get(stored_hash)
            if row is None:
                return False
            fields = (
                "share_id", "network_id", "pool_id", "job_id", "worker_id",
                "proof_hash", "work_digest", "nonce", "accepted_at",
            )
            if tuple(record[key] for key in fields) != tuple(row):
                return False
            previous = stored_hash
        return True

    def worker_stats(self) -> list[dict]:
        """Return measured accepted-share totals per worker."""
        with _connect(self.database) as conn:
            rows = conn.execute("""
                SELECT worker_id,COUNT(*),MAX(accepted_at)
                FROM pool_shares GROUP BY worker_id ORDER BY worker_id
            """).fetchall()
        return [
            {"worker_id": row[0], "accepted_shares": row[1], "last_accepted_at": row[2]}
            for row in rows
        ]

    def get_share(self, *, share_id: str, proof_hash: str) -> dict | None:
        """Look up an already committed share for safe idempotent request recovery."""
        with _connect(self.database) as conn:
            row = conn.execute("""
                SELECT share_id,network_id,pool_id,job_id,worker_id,proof_hash,
                       work_digest,nonce,accepted_at,event_hash
                FROM pool_shares WHERE share_id=? AND proof_hash=?
            """, (share_id, proof_hash)).fetchone()
        if row is None:
            return None
        keys = (
            "share_id", "network_id", "pool_id", "job_id", "worker_id",
            "proof_hash", "work_digest", "nonce", "accepted_at", "event_hash",
        )
        result = dict(zip(keys, row))
        result["nonce"] = _parse_nonce_text(result["nonce"])
        return result

    def list_shares(self, worker_id: str | None = None) -> list[dict]:
        with _connect(self.database) as conn:
            if worker_id is None:
                rows = conn.execute("""
                    SELECT share_id,network_id,pool_id,job_id,worker_id,proof_hash,
                           work_digest,nonce,accepted_at,event_hash
                    FROM pool_shares ORDER BY accepted_at,share_id
                """).fetchall()
            else:
                rows = conn.execute("""
                    SELECT share_id,network_id,pool_id,job_id,worker_id,proof_hash,
                           work_digest,nonce,accepted_at,event_hash
                    FROM pool_shares WHERE worker_id=? ORDER BY accepted_at,share_id
                """, (worker_id,)).fetchall()
        keys = (
            "share_id", "network_id", "pool_id", "job_id", "worker_id",
            "proof_hash", "work_digest", "nonce", "accepted_at", "event_hash",
        )
        result = []
        for row in rows:
            item = dict(zip(keys, row))
            item["nonce"] = _parse_nonce_text(item["nonce"])
            result.append(item)
        return result
