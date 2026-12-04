import tempfile
import time
import unittest
from pathlib import Path

from src.cryptic_policy.gates import (
    CCPPAtlasIndexGate, CCPPGODStageGate, CCPPMemoryPromotionGate,
    CCPPOrchestratorGate, CCPPTDOCArtifactGate,
)
from src.cryptic_policy.policy import (
    CCPPError, CCPPReceiptVerifier, append_policy_receipt,
    make_receipt_reference,
)


class CCPPDownstreamGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.ledger = self.root / "ccpp.jsonl"
        self.ledger_id = "cross-system-test-ledger"
        self.verifier = CCPPReceiptVerifier(self.ledger, ledger_id=self.ledger_id)

    def tearDown(self):
        self.temp.cleanup()

    def make_reference(self, gate_type, resource):
        now = int(time.time())
        committed = append_policy_receipt(self.ledger, {
            "schema": gate_type.EVENT_SCHEMA,
            "action": gate_type.ACTION,
            "purpose": gate_type.PURPOSE,
            "resource": resource,
            "issued_at": now - 1,
            "expires_at": now + 120,
            "consent_granted": True,
            "authorized": True,
        })
        return make_receipt_reference(committed, ledger_id=self.ledger_id)

    def test_orchestrator_memory_atlas_tdoc_and_god_gates(self):
        cases = [
            (CCPPOrchestratorGate, "job:history-reindex"),
            (CCPPMemoryPromotionGate, "memory:conversation-001"),
            (CCPPAtlasIndexGate, "atlas:record-001"),
            (CCPPTDOCArtifactGate, "tdoc:artifact-001"),
            (CCPPGODStageGate, "god:stage-validate"),
        ]
        for gate_type, resource in cases:
            with self.subTest(gate=gate_type.__name__):
                reference = self.make_reference(gate_type, resource)
                result = gate_type(self.verifier).admit(resource, reference)
                self.assertEqual(result["status"], "ADMITTED")
                self.assertTrue(result["execution_authorized"])

    def test_resource_and_action_mismatch_are_held(self):
        reference = self.make_reference(CCPPOrchestratorGate, "job:approved")
        gate = CCPPOrchestratorGate(self.verifier)
        with self.assertRaisesRegex(CCPPError, "action_gate_receipt_rejected"):
            gate.admit("job:other", reference)
        memory_gate = CCPPMemoryPromotionGate(self.verifier)
        with self.assertRaisesRegex(CCPPError, "action_gate_receipt_rejected"):
            memory_gate.admit("job:approved", reference)

    def test_missing_receipt_is_held(self):
        gate = CCPPOrchestratorGate(self.verifier)
        with self.assertRaisesRegex(CCPPError, "action_gate_receipt_required"):
            gate.admit("job:missing", None)


if __name__ == "__main__":
    unittest.main()
