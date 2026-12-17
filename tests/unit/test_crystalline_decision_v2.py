import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = ROOT / "schemas" / "crystalline" / "v2" / "adam-decision.schema.json"
SCHEMA = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA, format_checker=FormatChecker())


def digest(value="a" * 64):
    return {"algorithm": "sha256", "value": value}


def valid_decision(decision="ALLOW"):
    data = {
        "schema_version": "cryptic-adam-decision/v2",
        "decision_id": "decision-test-001",
        "policy_id": "adam-policy-test",
        "policy_version": "1.0.0",
        "policy_digest": digest("1" * 64),
        "candidate_id": "candidate-test",
        "candidate_digest": digest("2" * 64),
        "parent_root": digest("3" * 64),
        "environment_profile": {
            "profile_id": "ci-linux-py312",
            "profile_version": "1.0.0",
            "manifest_digest": digest("4" * 64),
        },
        "requested_capabilities": ["artifact.inspect"],
        "granted_capabilities": ["artifact.inspect"] if decision == "ALLOW" else [],
        "denied_capabilities": [] if decision == "ALLOW" else ["shell.execute"],
        "required_evidence_levels": ["E1"],
        "evidence_refs": ["evidence://candidate-test/source-digest"] if decision == "ALLOW" else [],
        "decision": decision,
        "reason_codes": [] if decision == "ALLOW" else ["EVIDENCE_INCOMPLETE"],
        "issued_at": "2026-12-17T00:00:00Z",
        "expires_at": "2026-12-18T00:00:00Z",
        "signature": {
            "algorithm": "Ed25519",
            "key_id": "adam-test-key-v1",
            "value": "A" * 86 + "==",
        },
    }
    return data


class CrystallineDecisionV2Tests(unittest.TestCase):
    def test_schema_is_valid_draft_2020_12(self):
        self.assertEqual(
            SCHEMA.get("$schema"),
            "https://json-schema.org/draft/2020-12/schema",
        )
        Draft202012Validator.check_schema(SCHEMA)

    def test_valid_allow_decision(self):
        self.assertEqual(list(VALIDATOR.iter_errors(valid_decision("ALLOW"))), [])

    def test_valid_deny_and_quarantine_decisions(self):
        for decision in ("DENY", "QUARANTINE"):
            with self.subTest(decision=decision):
                self.assertEqual(list(VALIDATOR.iter_errors(valid_decision(decision))), [])

    def test_allow_requires_evidence_reference(self):
        data = valid_decision("ALLOW")
        data["evidence_refs"] = []
        self.assertTrue(list(VALIDATOR.iter_errors(data)))

    def test_allow_requires_granted_capability(self):
        data = valid_decision("ALLOW")
        data["granted_capabilities"] = []
        self.assertTrue(list(VALIDATOR.iter_errors(data)))

    def test_deny_and_quarantine_require_reason_codes(self):
        for decision in ("DENY", "QUARANTINE"):
            with self.subTest(decision=decision):
                data = valid_decision(decision)
                data["reason_codes"] = []
                self.assertTrue(list(VALIDATOR.iter_errors(data)))

    def test_deny_and_quarantine_cannot_grant_capabilities(self):
        for decision in ("DENY", "QUARANTINE"):
            with self.subTest(decision=decision):
                data = valid_decision(decision)
                data["granted_capabilities"] = ["artifact.inspect"]
                self.assertTrue(list(VALIDATOR.iter_errors(data)))

    def test_required_evidence_levels_are_mandatory(self):
        data = valid_decision("ALLOW")
        del data["required_evidence_levels"]
        self.assertTrue(list(VALIDATOR.iter_errors(data)))

    def test_environment_profile_is_mandatory_and_digest_bound(self):
        data = valid_decision("ALLOW")
        del data["environment_profile"]
        self.assertTrue(list(VALIDATOR.iter_errors(data)))

        data = valid_decision("ALLOW")
        del data["environment_profile"]["manifest_digest"]
        self.assertTrue(list(VALIDATOR.iter_errors(data)))

    def test_signature_uses_ed25519_64_byte_base64_shape(self):
        data = valid_decision("ALLOW")
        self.assertEqual(list(VALIDATOR.iter_errors(data)), [])
        data["signature"]["value"] = "A" * 88
        self.assertTrue(list(VALIDATOR.iter_errors(data)))

    def test_schema_rejects_unknown_properties(self):
        data = valid_decision("ALLOW")
        data["unreviewed_permission"] = True
        self.assertTrue(list(VALIDATOR.iter_errors(data)))


if __name__ == "__main__":
    unittest.main()
