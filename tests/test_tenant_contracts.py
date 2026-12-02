"""Conformance tests for signed tenant contracts and restart recovery."""
import hashlib
import os
import sqlite3
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.mining.tenant_contracts import (
    Ed25519ContractKeyring,
    TenantContractAuthority,
    TenantContractError,
)
from src.mining.tenant_ledger import TenantEventLedger
from src.mining.tenant_qos import TenantLease, TenantQoSError, TenantQoSScheduler, Workload


def make_lease(**changes):
    values = dict(
        tenant_id="tenant-a",
        lease_id="lease-a",
        model_id="cryptic-model",
        model_revision="rev-0001",
        starts_at=100,
        expires_at=1000,
        reserved_units=4,
        burst_units=2,
        max_concurrent_requests=2,
        cryptic_assistance_enabled=True,
        assistance_units_per_request=1,
    )
    values.update(changes)
    return TenantLease(**values)


def make_workload(**changes):
    values = dict(
        request_id="request-a",
        tenant_id="tenant-a",
        model_id="cryptic-model",
        operation="inference",
        resource_units=2,
        submitted_at=150,
        deadline_at=200,
    )
    values.update(changes)
    return Workload(**values)


class TenantContractAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.database = os.path.join(self.tempdir.name, "tenant-authority.sqlite3")
        self.private_key = Ed25519PrivateKey.generate()
        self.keyring = Ed25519ContractKeyring(
            public_keys={"contract-k1": self.private_key.public_key()},
            private_keys={"contract-k1": self.private_key},
        )
        self.scheduler = TenantQoSScheduler(
            model_capacity_units=8,
            cryptic_assistance_capacity_units=2,
        )
        self.authority = TenantContractAuthority(
            self.database, self.scheduler, self.keyring,
        )

    def tearDown(self):
        self.tempdir.cleanup()

    def signed(self, contract_id="contract-a", lease=None):
        return self.authority.issue_contract(
            contract_id,
            lease or make_lease(),
            issued_at=120,
            key_id="contract-k1",
        )

    def test_signed_contract_registers_and_is_idempotent(self):
        envelope = self.signed()
        first = self.authority.register_signed_contract(envelope)
        second = self.authority.register_signed_contract(envelope)
        self.assertFalse(first["replayed"])
        self.assertTrue(second["replayed"])
        self.assertEqual(self.scheduler.status()["registered_leases"], 1)
        self.assertTrue(self.authority.ledger.verify()["valid"])

    def test_restart_recovers_signed_lease_and_closes_orphaned_work(self):
        envelope = self.signed()
        self.authority.register_signed_contract(envelope)
        self.authority.admit(make_workload())

        next_scheduler = TenantQoSScheduler(
            model_capacity_units=8,
            cryptic_assistance_capacity_units=2,
        )
        next_authority = TenantContractAuthority(
            self.database, next_scheduler, self.keyring,
        )
        result = next_authority.recover()

        self.assertTrue(result["recovered"])
        self.assertEqual(result["active_contracts"], 1)
        self.assertEqual(result["abandoned_model_requests"], 1)
        self.assertEqual(next_scheduler.status()["registered_leases"], 1)
        self.assertEqual(next_scheduler.status()["model_active_units"], 0)
        self.assertTrue(next_authority.ledger.verify()["valid"])
        event_types = [item["event_type"] for item in next_authority.ledger.events()]
        self.assertIn("workload_recovered_after_restart", event_types)

        third_scheduler = TenantQoSScheduler(
            model_capacity_units=8,
            cryptic_assistance_capacity_units=2,
        )
        third_authority = TenantContractAuthority(
            self.database, third_scheduler, self.keyring,
        )
        second_recovery = third_authority.recover()
        self.assertEqual(second_recovery["abandoned_model_requests"], 0)

    def test_existing_contracts_require_recovery_before_serving(self):
        self.authority.register_signed_contract(self.signed())
        next_scheduler = TenantQoSScheduler(
            model_capacity_units=8,
            cryptic_assistance_capacity_units=2,
        )
        next_authority = TenantContractAuthority(
            self.database, next_scheduler, self.keyring,
        )
        with self.assertRaisesRegex(TenantContractError, "tenant_contract_recovery_required"):
            next_authority.admit(make_workload())
        next_authority.recover()
        self.assertEqual(next_scheduler.status()["registered_leases"], 1)

    def test_invalid_signature_fails_before_scheduler_mutation(self):
        envelope = self.signed()
        envelope["payload"]["lease"]["model_revision"] = "attacker-revision"
        with self.assertRaisesRegex(TenantContractError, "contract_signature_invalid"):
            self.authority.register_signed_contract(envelope)
        self.assertEqual(self.scheduler.status()["registered_leases"], 0)
        self.assertEqual(self.authority.list_contracts(), [])

    def test_unknown_signing_key_fails_closed(self):
        other = Ed25519PrivateKey.generate()
        other_keyring = Ed25519ContractKeyring(
            public_keys={"other-key": other.public_key()},
            private_keys={"other-key": other},
        )
        envelope = other_keyring.sign(
            {
                "schema": "CRYPTIC-TENANT-CONTRACT/1",
                "contract_id": "contract-x",
                "key_id": "other-key",
                "issued_at": 120,
                "lease": __import__("dataclasses").asdict(make_lease()),
            },
            key_id="other-key",
        )
        with self.assertRaisesRegex(TenantContractError, "contract_signature_invalid"):
            self.authority.register_signed_contract(envelope)

    def test_stored_contract_tampering_is_detected_during_recovery(self):
        self.authority.register_signed_contract(self.signed())
        with sqlite3.connect(self.database) as conn:
            conn.execute(
                "UPDATE tenant_contracts SET contract_json=? WHERE contract_id=?",
                (b'{"schema":"forged"}', "contract-a"),
            )
        next_scheduler = TenantQoSScheduler(
            model_capacity_units=8,
            cryptic_assistance_capacity_units=2,
        )
        next_authority = TenantContractAuthority(
            self.database, next_scheduler, self.keyring,
        )
        with self.assertRaisesRegex(TenantContractError, "stored_contract_signature_invalid"):
            next_authority.recover()
        self.assertEqual(next_scheduler.status()["registered_leases"], 0)

    def test_request_id_claim_is_durable_and_replay_protected_after_restart(self):
        self.authority.register_signed_contract(self.signed())
        self.authority.claim_request(
            request_id="request-once",
            contract_id="contract-a",
            tenant_id="tenant-a",
            model_id="cryptic-model",
            model_revision="rev-0001",
        )
        with self.assertRaisesRegex(TenantContractError, "request_id_replayed"):
            self.authority.claim_request(
                request_id="request-once",
                contract_id="contract-a",
                tenant_id="tenant-a",
                model_id="cryptic-model",
                model_revision="rev-0001",
            )
        next_scheduler = TenantQoSScheduler(
            model_capacity_units=8,
            cryptic_assistance_capacity_units=2,
        )
        next_authority = TenantContractAuthority(
            self.database, next_scheduler, self.keyring,
        )
        next_authority.recover()
        with sqlite3.connect(self.database) as conn:
            status = conn.execute(
                "SELECT status FROM tenant_requests WHERE request_id='request-once'"
            ).fetchone()[0]
        self.assertEqual(status, "ABANDONED")
        with self.assertRaisesRegex(TenantContractError, "request_id_replayed"):
            next_authority.claim_request(
                request_id="request-once",
                contract_id="contract-a",
                tenant_id="tenant-a",
                model_id="cryptic-model",
                model_revision="rev-0001",
            )

    def test_request_idempotency_keys_are_scoped_per_tenant(self):
        self.authority.register_signed_contract(self.signed())
        second = self.authority.issue_contract(
            "contract-b",
            make_lease(
                tenant_id="tenant-b",
                lease_id="lease-b",
                model_id="cryptic-model",
                model_revision="rev-0001",
                reserved_units=2,
            ),
            issued_at=120,
            key_id="contract-k1",
        )
        self.authority.register_signed_contract(second)
        self.authority.claim_request(
            request_id="same-id",
            contract_id="contract-a",
            tenant_id="tenant-a",
            model_id="cryptic-model",
            model_revision="rev-0001",
        )
        self.authority.claim_request(
            request_id="same-id",
            contract_id="contract-b",
            tenant_id="tenant-b",
            model_id="cryptic-model",
            model_revision="rev-0001",
        )

    def test_contract_resolution_is_tenant_model_and_time_scoped(self):
        self.authority.register_signed_contract(self.signed())
        resolved = self.authority.resolve_contract("tenant-a", "cryptic-model", now=150)
        self.assertEqual(resolved["lease"]["model_revision"], "rev-0001")
        with self.assertRaisesRegex(TenantContractError, "active_model_contract_not_found"):
            self.authority.resolve_contract("tenant-b", "cryptic-model", now=150)
        with self.assertRaisesRegex(TenantContractError, "active_model_contract_not_found"):
            self.authority.resolve_contract("tenant-a", "cryptic-model", now=1000)

    def test_usage_meter_is_durable_idempotent_and_prompt_redacted(self):
        self.authority.register_signed_contract(self.signed())
        prompt_hash = hashlib.sha256(b"confidential customer prompt").hexdigest()
        self.authority.claim_request(
            request_id="request-metered",
            contract_id="contract-a",
            tenant_id="tenant-a",
            model_id="cryptic-model",
            model_revision="rev-0001",
        )
        args = dict(
            contract_id="contract-a",
            request_id="request-metered",
            tenant_id="tenant-a",
            model_id="cryptic-model",
            model_revision="rev-0001",
            input_tokens=17,
            output_tokens=29,
            latency_ms=450,
            bytes_in=120,
            bytes_out=240,
            status="succeeded",
            prompt_sha256=prompt_hash,
        )
        first = self.authority.record_usage(**args)
        replay = self.authority.record_usage(**args)
        self.assertFalse(first["replayed"])
        self.assertTrue(replay["replayed"])
        records = self.authority.usage_records("tenant-a")
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["output_tokens"], 29)
        self.assertNotIn("confidential customer prompt", repr(records))
        event_text = repr(self.authority.ledger.events())
        self.assertNotIn("confidential customer prompt", event_text)
        self.assertIn(prompt_hash, event_text)
        self.assertTrue(self.authority.ledger.verify()["valid"])
        changed = dict(args, output_tokens=30)
        with self.assertRaisesRegex(TenantContractError, "usage_request_id_conflict"):
            self.authority.record_usage(**changed)

    def test_contract_digest_column_tampering_is_detected(self):
        self.authority.register_signed_contract(self.signed())
        with sqlite3.connect(self.database) as conn:
            conn.execute(
                "UPDATE tenant_contracts SET contract_digest=? WHERE contract_id=?",
                ("0" * 64, "contract-a"),
            )
        next_scheduler = TenantQoSScheduler(
            model_capacity_units=8,
            cryptic_assistance_capacity_units=2,
        )
        next_authority = TenantContractAuthority(
            self.database, next_scheduler, self.keyring,
        )
        with self.assertRaisesRegex(TenantContractError, "stored_contract_digest_mismatch"):
            next_authority.recover()

    def test_usage_table_tampering_is_detected_against_hash_chain(self):
        self.authority.register_signed_contract(self.signed())
        self.authority.claim_request(
            request_id="tamper-usage",
            contract_id="contract-a",
            tenant_id="tenant-a",
            model_id="cryptic-model",
            model_revision="rev-0001",
        )
        self.authority.record_usage(
            contract_id="contract-a", request_id="tamper-usage",
            tenant_id="tenant-a", model_id="cryptic-model",
            model_revision="rev-0001", input_tokens=1, output_tokens=2,
            latency_ms=3, bytes_in=4, bytes_out=5, status="succeeded",
            prompt_sha256=hashlib.sha256(b"prompt").hexdigest(),
        )
        with sqlite3.connect(self.database) as conn:
            conn.execute(
                "UPDATE tenant_usage SET output_tokens=999 WHERE request_id=? AND tenant_id=?",
                ("tamper-usage", "tenant-a"),
            )
        with self.assertRaisesRegex(TenantContractError, "usage_ledger_mismatch"):
            self.authority.usage_records("tenant-a")

    def test_revocation_is_persistent_and_prevents_recovery(self):
        self.authority.register_signed_contract(self.signed())
        result = self.authority.revoke_contract("contract-a")
        self.assertTrue(result["revoked"])
        next_scheduler = TenantQoSScheduler(
            model_capacity_units=8,
            cryptic_assistance_capacity_units=2,
        )
        next_authority = TenantContractAuthority(
            self.database, next_scheduler, self.keyring,
        )
        recovered = next_authority.recover()
        self.assertEqual(recovered["active_contracts"], 0)
        self.assertEqual(next_scheduler.status()["registered_leases"], 0)
        self.assertEqual(next_authority.list_contracts()[0]["status"], "REVOKED")

    def test_active_workload_blocks_contract_revocation(self):
        self.authority.register_signed_contract(self.signed())
        self.authority.admit(make_workload())
        with self.assertRaisesRegex(TenantQoSError, "lease_has_active_workloads"):
            self.authority.revoke_contract("contract-a")
        self.authority.release("request-a")
        self.assertTrue(self.authority.revoke_contract("contract-a")["revoked"])

    def test_overlapping_reserved_contracts_fail_closed(self):
        self.authority.register_signed_contract(self.signed())
        other = self.authority.issue_contract(
            "contract-b",
            make_lease(
                tenant_id="tenant-b",
                lease_id="lease-b",
                reserved_units=5,
                burst_units=0,
            ),
            issued_at=120,
            key_id="contract-k1",
        )
        with self.assertRaisesRegex(TenantQoSError, "reserved_capacity_exceeded"):
            self.authority.register_signed_contract(other)
        self.assertEqual(len(self.authority.list_contracts()), 1)

    def test_recovery_refuses_corrupt_event_ledger(self):
        self.authority.register_signed_contract(self.signed())
        with sqlite3.connect(self.database) as conn:
            conn.execute("DROP TRIGGER tenant_events_no_update")
            conn.execute(
                "UPDATE tenant_events SET event_json=? WHERE sequence=1",
                (b'{"event_type":"tampered"}',),
            )
        next_scheduler = TenantQoSScheduler(
            model_capacity_units=8,
            cryptic_assistance_capacity_units=2,
        )
        next_authority = TenantContractAuthority(
            self.database, next_scheduler, self.keyring,
        )
        with self.assertRaisesRegex(TenantContractError, "tenant_event_ledger_invalid"):
            next_authority.recover()
        self.assertEqual(next_scheduler.status()["registered_leases"], 0)


if __name__ == "__main__":
    unittest.main()
