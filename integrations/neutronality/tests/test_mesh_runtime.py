import os
import secrets
import sqlite3
import time
from unittest.mock import patch
import tempfile
import unittest
from pathlib import Path
from integrations.neutronality import mesh_runtime as mesh

class MeshRuntimeTests(unittest.TestCase):
    def test_canonical_json_is_stable(self):
        self.assertEqual(mesh.canonical({"b":2,"a":1}),mesh.canonical({"a":1,"b":2}))
    def test_aes_gcm_round_trip(self):
        aad=b"test-context";nonce,ciphertext=mesh.encrypt_payload({"event":"pulse","n":7},aad)
        self.assertEqual(mesh.decrypt_payload(nonce,ciphertext,aad),{"event":"pulse","n":7})
    def test_aes_gcm_rejects_tampering(self):
        aad=b"test-context";nonce,ciphertext=mesh.encrypt_payload({"event":"pulse"},aad)
        changed=("0" if ciphertext[0]!="0" else "1")+ciphertext[1:]
        with self.assertRaises(Exception):mesh.decrypt_payload(nonce,changed,aad)
    def test_allowlist_is_explicit(self):
        self.assertIn("raven.emit",mesh.ALLOWED_TYPES);self.assertNotIn("shell.exec",mesh.ALLOWED_TYPES)
    def test_mining_mint_and_repair_event_types_are_allowlisted(self):
        expected = {
            "mining.job.observed", "mining.receipt.computed",
            "mining.receipt.replay_claimed", "mining.node.acceptance_observed",
            "asset.observation.recorded", "mint.proposal.recorded",
            "mint.policy.decision_observed", "mint.chain.confirmation_observed",
            "accessibility.status", "repair.source.observed",
            "repair.patch.proposed", "repair.patch.validated", "crypto.verification.result",
        }
        self.assertTrue(expected.issubset(mesh.ALLOWED_TYPES))

    def test_secret_bearing_event_payload_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "secret-bearing"):
            mesh.append_event("mining.receipt.computed", "unit-test", {"wallet_seed": "must-not-enter-mesh"})
        with self.assertRaisesRegex(ValueError, "secret-bearing"):
            mesh.append_event("mint.proposal.recorded", "unit-test", {"api_key": "must-not-enter-mesh"})

    def test_status_cors_requires_exact_configured_origin(self):
        with patch.dict(os.environ, {"NEXUS_MESH_ALLOWED_ORIGIN": "http://localhost:5173"}):
            self.assertEqual(mesh.allowed_browser_origin("http://localhost:5173"), "http://localhost:5173")
            self.assertIsNone(mesh.allowed_browser_origin("http://evil.example"))
            self.assertIsNone(mesh.allowed_browser_origin("*"))

    def test_status_projection_reports_local_degraded_state_without_fake_workers(self):
        old_db = mesh.DB
        with tempfile.TemporaryDirectory() as temp:
            mesh.DB = Path(temp) / "status.sqlite3"
            try:
                status = mesh.status_projection()
                self.assertEqual(status["schemaVersion"], "1.1")
                self.assertEqual(status["nodes"]["registered"], 0)
                self.assertEqual(status["nodes"]["online"], 0)
                self.assertEqual(status["alerts"]["stateChanges24h"], 0)
                self.assertEqual(status["alerts"]["revisionChanges24h"], 0)
                self.assertIsNone(status["alerts"]["lastAlertAt"])
                self.assertEqual(status["mesh"]["status"], "DEGRADED")
                self.assertEqual(status["mesh"]["environment"], "local-ledger-with-enrolled-nodes")
                self.assertEqual(status["mining"]["profiles"], [])
                self.assertEqual(status["mining"]["coverage"], "UNKNOWN")
                self.assertEqual(status["mint"]["status"], "DISABLED")
                self.assertEqual(status["provenance"]["appendOnlyLedger"], "AVAILABLE")
                self.assertEqual(status["provenance"]["replayVerifier"], "UNAVAILABLE")
                self.assertEqual(status["governance"]["gate"], "YELLOW")
                self.assertEqual(status["governance"]["stage"], "OBSERVE")
            finally:
                mesh.DB = old_db

    def test_device_enrollment_signed_heartbeat_and_replay_rejection(self):
        old_db = mesh.DB
        with tempfile.TemporaryDirectory() as temp:
            mesh.DB = Path(temp) / "nodes.sqlite3"
            try:
                enrolled = mesh.enroll_node("node-samsung-a15", {
                    "device_name": "Samsung A15", "platform": "android-termux",
                    "architecture": "aarch64", "agent_version": "1.0.0", "repository": "Azazeleous/The-Mint",
                    "software_revision": "1" * 40,
                    "capabilities": ["mesh.heartbeat", "mining.worker"],
                    "health": "OK",
                })
                payload = {
                    "device_name": "Samsung A15", "platform": "android-termux",
                    "architecture": "aarch64", "agent_version": "1.0.0", "repository": "Azazeleous/The-Mint",
                    "software_revision": "2" * 40,
                    "capabilities": ["mesh.heartbeat", "mining.worker"],
                    "health": "OK",
                }
                timestamp = str(int(time.time()))
                nonce = secrets.token_hex(16)
                signature = mesh.node_signature(enrolled["credential"], timestamp, nonce, payload)
                accepted = mesh.accept_node_heartbeat(enrolled["node_id"], timestamp, nonce, signature, payload)
                self.assertEqual(accepted["state"], "ONLINE")
                self.assertEqual(accepted["sequence"], 1)
                inventory = mesh.node_inventory()
                self.assertEqual(inventory["counts"]["online"], 1)
                self.assertEqual(inventory["nodes"][0]["node_id"], "node-samsung-a15")
                alerts = [e for e in mesh.read_events() if e["event_type"] == "mesh.node.software_revision_changed"]
                self.assertEqual(len(alerts), 1)
                self.assertEqual(alerts[0]["payload"]["current_revision"], "2" * 40)
                self.assertEqual(mesh.status_projection()["alerts"]["revisionChanges24h"], 1)
                with self.assertRaisesRegex(ValueError, "replay"):
                    mesh.accept_node_heartbeat(enrolled["node_id"], timestamp, nonce, signature, payload)
                self.assertTrue(mesh.verify_ledger()["valid"])
            finally:
                mesh.DB = old_db

    def test_inventory_emits_stale_transition_after_heartbeat_expiry(self):
        old_db = mesh.DB
        with tempfile.TemporaryDirectory() as temp:
            mesh.DB = Path(temp) / "stale.sqlite3"
            try:
                enrolled = mesh.enroll_node("node-stale-test", {
                    "device_name": "Stale Test", "platform": "linux",
                    "architecture": "x86_64", "agent_version": "1.0.0",
                    "capabilities": ["mesh.heartbeat"], "health": "OK",
                })
                with mesh.connect() as db:
                    db.execute("UPDATE nodes SET state='ONLINE',last_seen=?,sequence=1 WHERE node_id=?",
                               (time.time() - mesh.NODE_HEARTBEAT_TTL - 1, enrolled["node_id"]))
                inventory = mesh.node_inventory()
                self.assertEqual(inventory["nodes"][0]["state"], "STALE")
                transitions = [e for e in mesh.read_events() if e["event_type"] == "mesh.node.state_changed" and e["payload"].get("to") == "STALE"]
                self.assertEqual(len(transitions), 1)
            finally:
                mesh.DB = old_db

    def test_revoked_node_and_location_or_secret_payloads_are_rejected(self):
        old_db = mesh.DB
        with tempfile.TemporaryDirectory() as temp:
            mesh.DB = Path(temp) / "revoked.sqlite3"
            try:
                enrolled = mesh.enroll_node("node-home-server", {
                    "device_name": "Home Server", "platform": "linux",
                    "architecture": "x86_64", "agent_version": "1.0.0",
                    "capabilities": ["mesh.heartbeat"], "health": "OK",
                })
                payload = {
                    "device_name": "Home Server", "platform": "linux",
                    "architecture": "x86_64", "agent_version": "1.0.0",
                    "capabilities": ["mesh.heartbeat"], "health": "OK",
                }
                timestamp, nonce = str(int(time.time())), secrets.token_hex(16)
                signature = mesh.node_signature(enrolled["credential"], timestamp, nonce, payload)
                mesh.revoke_node(enrolled["node_id"])
                with self.assertRaisesRegex(ValueError, "revoked"):
                    mesh.accept_node_heartbeat(enrolled["node_id"], timestamp, nonce, signature, payload)
                with self.assertRaisesRegex(ValueError, "unsupported"):
                    mesh.validate_node_metadata({**payload, "gps_coordinates": "private"})
                with self.assertRaisesRegex(ValueError, "unsupported"):
                    mesh.validate_node_metadata({**payload, "private_key": "never"})
            finally:
                mesh.DB = old_db

    def test_ledger_chain_and_tamper_detection(self):
        old_db=mesh.DB
        with tempfile.TemporaryDirectory() as temp:
            mesh.DB=Path(temp)/"test.sqlite3"
            try:
                mesh.append_event("raven.emit","unit-test",{"signal":"pulse"})
                self.assertTrue(mesh.verify_ledger()["valid"])
                with mesh.connect() as db:
                    db.execute("UPDATE events SET ciphertext=? WHERE seq=1",("00",))
                self.assertFalse(mesh.verify_ledger()["valid"])
            finally:
                mesh.DB=old_db

if __name__=="__main__":unittest.main()
