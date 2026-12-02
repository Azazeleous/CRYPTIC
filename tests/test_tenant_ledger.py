"""Tests for the CRYPTIC tenant event ledger and scheduler audit integration."""
import os
import sqlite3
import tempfile
import unittest

from src.mining.tenant_ledger import TenantEventLedger
from src.mining.tenant_qos import TenantLease, TenantQoSScheduler, Workload


class TenantEventLedgerTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.database = os.path.join(self.tempdir.name, "tenant-events.sqlite3")
        self.ledger = TenantEventLedger(self.database)

    def tearDown(self):
        self.tempdir.cleanup()

    def test_append_and_verify_hash_chain(self):
        first = self.ledger.append("lease_registered", {"lease_id": "lease-a"})
        second = self.ledger.append("workload_admitted", {"request_id": "req-a"})
        self.assertEqual(first["sequence"], 1)
        self.assertEqual(second["sequence"], 2)
        result = self.ledger.verify()
        self.assertTrue(result["valid"])
        self.assertEqual(result["verified_events"], 2)
        self.assertEqual(len(result["head_hash"]), 64)

    def test_event_rows_are_immutable(self):
        self.ledger.append("lease_registered", {"lease_id": "lease-a"})
        with sqlite3.connect(self.database) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE tenant_events SET event_type='changed' WHERE sequence=1")
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM tenant_events WHERE sequence=1")

    def test_tampering_is_detected_after_trigger_bypass(self):
        self.ledger.append("lease_registered", {"lease_id": "lease-a"})
        with sqlite3.connect(self.database) as conn:
            conn.execute("DROP TRIGGER tenant_events_no_update")
            conn.execute(
                "UPDATE tenant_events SET event_json=? WHERE sequence=1",
                (b'{"event_type":"forged"}',),
            )
        result = self.ledger.verify()
        self.assertFalse(result["valid"])
        self.assertIn(result["reason"], {"event_content_mismatch", "event_hash_mismatch"})

    def test_scheduler_lifecycle_is_written_to_ledger(self):
        scheduler = TenantQoSScheduler(
            model_capacity_units=8, cryptic_assistance_capacity_units=2,
            event_sink=self.ledger.append,
        )
        scheduler.register_lease(TenantLease(
            tenant_id="tenant-a", lease_id="lease-a", model_id="gaia-core",
            model_revision="rev-1", starts_at=100, expires_at=1000,
            reserved_units=4, burst_units=2, max_concurrent_requests=2,
        ))
        scheduler.admit(Workload(
            request_id="req-a", tenant_id="tenant-a", model_id="gaia-core",
            operation="inference", resource_units=1, submitted_at=150,
        ))
        scheduler.release("req-a")
        result = self.ledger.verify()
        self.assertTrue(result["valid"])
        self.assertEqual(result["verified_events"], 3)
        self.assertEqual(
            [item["event_type"] for item in self.ledger.events()],
            ["lease_registered", "workload_admitted", "workload_released"],
        )


if __name__ == "__main__":
    unittest.main()
