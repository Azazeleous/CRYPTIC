import importlib.util
import tempfile
import time
import unittest
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1] / "integrations" / "neutronality" / "node_reconciler.py"
spec = importlib.util.spec_from_file_location("node_reconciler", MODULE)
reconciler = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reconciler)

class NodeReconcilerTests(unittest.TestCase):
    def test_revision_alert_requires_fresh_matching_local_inventory(self):
        now = time.time()
        event = {
            "event_id": "evt-1",
            "event_type": "mesh.node.software_revision_changed",
            "payload": {"node_id": "node-a", "repository": "owner/repo", "current_revision": "a" * 40},
        }
        inventory = {"nodes": [{
            "node_id": "node-a", "state": "ONLINE", "last_seen": now,
            "metadata": {"repository": "owner/repo", "software_revision": "a" * 40},
        }]}
        result = reconciler.reconcile_event(event, inventory)
        self.assertEqual(result["decision"], "LOCAL_STATUS_CONFIRMED")
        inventory["nodes"][0]["metadata"]["software_revision"] = "b" * 40
        self.assertEqual(reconciler.reconcile_event(event, inventory)["decision"], "LOCAL_STATUS_MISMATCH")

    def test_stale_transition_is_confirmed_by_local_inventory(self):
        old = time.time() - reconciler.HEARTBEAT_TTL - 10
        event = {
            "event_id": "evt-stale",
            "event_type": "mesh.node.state_changed",
            "payload": {"node_id": "node-a", "from": "ONLINE", "to": "STALE"},
        }
        inventory = {"nodes": [{
            "node_id": "node-a", "state": "STALE", "last_seen": old,
            "metadata": {"repository": "owner/repo", "software_revision": "a" * 40},
        }]}
        result = reconciler.reconcile_event(event, inventory)
        self.assertEqual(result["decision"], "LOCAL_STATUS_CONFIRMED")
        self.assertEqual(result["reason"], "heartbeat_ttl_expiry_confirmed_by_local_inventory")

    def test_receipt_ledger_is_hash_chained_and_deduplicates_events(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "receipts.jsonl"
            record = {"event_id": "evt-1", "event_type": "mesh.node.state_changed", "node_id": "node-a",
                      "decision": "LOCAL_STATUS_CONFIRMED", "reason": "test", "observed_at": "2026-12-08T00:00:00Z"}
            self.assertEqual(reconciler.append_receipts(path, [record]), 1)
            self.assertEqual(reconciler.append_receipts(path, [record]), 0)
            self.assertEqual(len(reconciler.verify_receipt_ledger(path)), 1)
            path.write_text(path.read_text().replace("LOCAL_STATUS_CONFIRMED", "LOCAL_STATUS_MISMATCH"))
            with self.assertRaisesRegex(ValueError, "hash mismatch"):
                reconciler.verify_receipt_ledger(path)

if __name__ == "__main__":
    unittest.main()
