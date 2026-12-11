import sqlite3
import unittest
from pathlib import Path


class MiningReceiptMigrationTests(unittest.TestCase):
    def test_migration_creates_indexed_receipt_schema(self):
        migration=Path(__file__).parents[1]/"cloudflare"/"sos-mesh"/"migrations"/"0002_mining_receipts.sql"
        db=sqlite3.connect(":memory:")
        db.executescript(migration.read_text(encoding="utf-8"))
        columns={row[1] for row in db.execute("PRAGMA table_info(mining_receipts)")}
        self.assertTrue({"receipt_sha256","receipt_id","job_id","network_id","adapter_id","status","r2_key","nonce","nonce_start","nonce_end_exclusive","block_hash","local_ledger_sequence","local_previous_hash","local_event_hash","received_at"}.issubset(columns))
        indexes={row[1] for row in db.execute("PRAGMA index_list(mining_receipts)")}
        self.assertIn("idx_mining_receipts_job",indexes)
        self.assertIn("idx_mining_receipts_network_status",indexes)


if __name__=="__main__":
    unittest.main()
