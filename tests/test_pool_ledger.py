import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from src.consensus.pool_ledger import PoolLedgerError, PoolShareLedger


class PoolLedgerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.database = Path(self.tmp.name) / "pool.sqlite3"
        self.ledger = PoolShareLedger(self.database)
        self.share = {
            "accepted": True, "share_id": "a" * 64, "network_id": "hccgn-test",
            "pool_id": "gaia-internal", "job_id": "b" * 32, "worker_id": "worker-a",
            "proof_hash": "c" * 64, "work_digest": "d" * 64, "nonce": 7, "accepted_at": 1002,
        }

    def tearDown(self):
        self.tmp.cleanup()

    def test_records_verified_share_and_verifies_event_chain(self):
        result = self.ledger.record_accepted_share(self.share)
        self.assertTrue(result["recorded"])
        self.assertTrue(self.ledger.verify_chain())
        self.assertEqual(len(self.ledger.list_shares("worker-a")), 1)

    def test_exact_share_retry_is_idempotent_but_conflicting_proof_is_rejected(self):
        first = self.ledger.record_accepted_share(self.share)
        retry = dict(self.share)
        retry["accepted_at"] = 1003
        second = self.ledger.record_accepted_share(retry)
        self.assertTrue(second["recorded"])
        self.assertTrue(second["replayed"])
        self.assertEqual(first["event_hash"], second["event_hash"])
        conflicting = dict(self.share)
        conflicting["share_id"] = "e" * 64
        with self.assertRaisesRegex(PoolLedgerError, "replay"):
            self.ledger.record_accepted_share(conflicting)
        self.assertEqual(len(self.ledger.list_shares()), 1)

    def test_unverified_share_cannot_be_recorded(self):
        changed = dict(self.share)
        changed["accepted"] = False
        with self.assertRaisesRegex(PoolLedgerError, "verified"):
            self.ledger.record_accepted_share(changed)

    def test_event_rows_are_immutable_through_database_api(self):
        self.ledger.record_accepted_share(self.share)
        with sqlite3.connect(self.ledger.database) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM pool_events")

    def test_share_table_tampering_is_detected_by_journal_audit(self):
        self.ledger.record_accepted_share(self.share)
        with sqlite3.connect(self.ledger.database) as conn:
            conn.execute("DROP TRIGGER pool_shares_no_delete")
            conn.execute("DELETE FROM pool_shares")
        self.assertFalse(self.ledger.verify_chain())

    def test_tampered_event_chain_is_detected(self):
        self.ledger.record_accepted_share(self.share)
        with sqlite3.connect(self.ledger.database) as conn:
            conn.execute("DROP TRIGGER pool_events_no_update")
            conn.execute("UPDATE pool_events SET event_json=? WHERE event_id=1", (b"{}",))
        self.assertFalse(self.ledger.verify_chain())

    def test_full_uint64_nonce_round_trips_through_sqlite(self):
        share = dict(self.share)
        share["nonce"] = (1 << 64) - 1
        self.ledger.record_accepted_share(share)
        self.assertTrue(self.ledger.verify_chain())
        self.assertEqual(self.ledger.list_shares()[0]["nonce"], (1 << 64) - 1)
        recovered = self.ledger.get_share(share_id=share["share_id"], proof_hash=share["proof_hash"])
        self.assertEqual(recovered["nonce"], (1 << 64) - 1)

    def test_rejects_nonce_outside_uint64_and_boolean(self):
        for nonce in (True, -1, 1 << 64):
            share = dict(self.share)
            share["nonce"] = nonce
            with self.assertRaisesRegex(PoolLedgerError, "nonce_invalid"):
                self.ledger.record_accepted_share(share)

    def test_migrates_legacy_integer_nonce_schema_without_losing_chain(self):
        legacy_db = Path(self.tmp.name) / "legacy.sqlite3"
        share_record = {key: self.share[key] for key in self.share if key != "accepted"}
        event = {"event_type": "pool.share.accepted", "share": share_record}
        encoded = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        event_hash = hashlib.sha256(bytes.fromhex("0" * 64) + encoded).hexdigest()
        with sqlite3.connect(legacy_db) as conn:
            conn.executescript("""
                CREATE TABLE pool_events(
                  event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                  event_type TEXT NOT NULL,
                  event_json BLOB NOT NULL,
                  previous_hash TEXT NOT NULL CHECK(length(previous_hash)=64),
                  event_hash TEXT NOT NULL UNIQUE CHECK(length(event_hash)=64)
                );
                CREATE TABLE pool_shares(
                  share_id TEXT PRIMARY KEY, network_id TEXT NOT NULL, pool_id TEXT NOT NULL,
                  job_id TEXT NOT NULL, worker_id TEXT NOT NULL, proof_hash TEXT NOT NULL UNIQUE,
                  work_digest TEXT NOT NULL, nonce INTEGER NOT NULL CHECK(nonce>=0),
                  accepted_at INTEGER NOT NULL CHECK(accepted_at>=0),
                  event_hash TEXT NOT NULL UNIQUE REFERENCES pool_events(event_hash)
                );
            """)
            conn.execute(
                "INSERT INTO pool_events(event_type,event_json,previous_hash,event_hash) VALUES(?,?,?,?)",
                ("pool.share.accepted", encoded, "0" * 64, event_hash),
            )
            conn.execute("""
                INSERT INTO pool_shares(
                  share_id,network_id,pool_id,job_id,worker_id,proof_hash,
                  work_digest,nonce,accepted_at,event_hash
                ) VALUES(?,?,?,?,?,?,?,?,?,?)
            """, (
                self.share["share_id"], self.share["network_id"], self.share["pool_id"],
                self.share["job_id"], self.share["worker_id"], self.share["proof_hash"],
                self.share["work_digest"], self.share["nonce"], self.share["accepted_at"], event_hash,
            ))
        migrated = PoolShareLedger(legacy_db)
        with sqlite3.connect(legacy_db) as conn:
            nonce_type = next(row[2] for row in conn.execute("PRAGMA table_info(pool_shares)") if row[1] == "nonce")
        self.assertEqual(nonce_type.upper(), "TEXT")
        self.assertTrue(migrated.verify_chain())
        self.assertEqual(migrated.list_shares()[0]["nonce"], 7)

    def test_broken_database_symlink_is_rejected(self):
        link = Path(self.tmp.name) / "broken.sqlite3"
        try:
            link.symlink_to(Path(self.tmp.name) / "missing-target.sqlite3")
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation is not permitted on this runner")
        with self.assertRaisesRegex(PoolLedgerError, "symlink"):
            PoolShareLedger(link)


if __name__ == "__main__":
    unittest.main()
