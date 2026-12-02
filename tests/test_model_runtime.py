"""Tenant inference orchestration and model-runtime adapter tests."""
import os
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.mining.model_runtime import (
    ModelResponse,
    ModelRuntimeError,
    ModelRuntimeRegistry,
    OllamaRuntimeAdapter,
    TenantModelService,
)
from src.mining.tenant_contracts import (
    Ed25519ContractKeyring,
    TenantContractAuthority,
    TenantContractError,
)
from src.mining.tenant_qos import TenantLease, TenantQoSScheduler


class TestRuntimeAdapter:
    def __init__(self, revision="rev-0001", fail=False):
        self.revision = revision
        self.fail = fail
        self.calls = 0
        self.last_timeout = None

    def verify_revision(self):
        return self.revision

    def infer(self, prompt, *, max_output_tokens, temperature, timeout_seconds=None):
        self.calls += 1
        self.last_timeout = timeout_seconds
        if self.fail:
            raise ModelRuntimeError("provider_unavailable")
        return ModelResponse(
            text="CRYPTIC model response",
            provider="test-adapter",
            model_revision=self.revision,
            input_tokens=12,
            output_tokens=24,
            latency_ms=35,
            bytes_in=len(prompt.encode("utf-8")),
            bytes_out=len("CRYPTIC model response".encode("utf-8")),
        )


class TenantModelServiceTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.database = os.path.join(self.tempdir.name, "tenant-model.sqlite3")
        private = Ed25519PrivateKey.generate()
        keyring = Ed25519ContractKeyring(
            public_keys={"tenant-key-1": private.public_key()},
            private_keys={"tenant-key-1": private},
        )
        self.scheduler = TenantQoSScheduler(
            model_capacity_units=4,
            cryptic_assistance_capacity_units=1,
        )
        self.authority = TenantContractAuthority(self.database, self.scheduler, keyring)
        lease = TenantLease(
            tenant_id="tenant-a",
            lease_id="lease-a",
            model_id="cryptic-model",
            model_revision="rev-0001",
            starts_at=100,
            expires_at=1000,
            reserved_units=2,
            burst_units=1,
            max_concurrent_requests=2,
            cryptic_assistance_enabled=False,
            assistance_units_per_request=0,
        )
        envelope = self.authority.issue_contract(
            "contract-a", lease, issued_at=120, key_id="tenant-key-1",
        )
        self.authority.register_signed_contract(envelope)
        self.adapter = TestRuntimeAdapter()
        self.registry = ModelRuntimeRegistry()
        self.registry.register("cryptic-model", "rev-0001", self.adapter)
        self.service = TenantModelService(
            self.authority, self.registry, clock=lambda: 150,
        )

    def tearDown(self):
        self.tempdir.cleanup()

    def test_inference_is_admitted_metered_and_released(self):
        result = self.service.infer(
            "tenant-a", "request-1", "cryptic-model", "hello CRYPTIC",
            max_output_tokens=128, temperature=0.1, deadline_at=200,
        )
        self.assertEqual(result["text"], "CRYPTIC model response")
        self.assertEqual(result["model_revision"], "rev-0001")
        self.assertTrue(result["released"])
        self.assertEqual(result["usage"]["input_tokens"], 12)
        self.assertEqual(result["usage"]["output_tokens"], 24)
        self.assertEqual(self.adapter.calls, 1)
        self.assertGreater(self.adapter.last_timeout, 0)
        self.assertLessEqual(self.adapter.last_timeout, 50)
        self.assertEqual(len(self.authority.usage_records("tenant-a")), 1)
        self.assertEqual(self.scheduler.status()["model_active_units"], 0)

    def test_request_id_replay_is_rejected_before_second_inference(self):
        self.service.infer(
            "tenant-a", "request-once", "cryptic-model", "first",
            deadline_at=200,
        )
        with self.assertRaisesRegex(TenantContractError, "request_id_replayed"):
            self.service.infer(
                "tenant-a", "request-once", "cryptic-model", "replay",
                deadline_at=200,
            )
        self.assertEqual(self.adapter.calls, 1)

    def test_wrong_tenant_cannot_use_another_tenants_model_contract(self):
        with self.assertRaisesRegex(TenantContractError, "active_model_contract_not_found"):
            self.service.infer(
                "tenant-b", "request-tenant-b", "cryptic-model", "hello",
                deadline_at=200,
            )
        self.assertEqual(self.adapter.calls, 0)

    def test_pinned_revision_mismatch_fails_before_admission(self):
        other_registry = ModelRuntimeRegistry()
        other_registry.register(
            "cryptic-model", "rev-0002", TestRuntimeAdapter("rev-0002"),
        )
        service = TenantModelService(
            self.authority, other_registry, clock=lambda: 150,
        )
        with self.assertRaisesRegex(ModelRuntimeError, "model_revision_mismatch"):
            service.infer(
                "tenant-a", "request-revision", "cryptic-model", "hello",
                deadline_at=200,
            )
        self.assertEqual(self.scheduler.status()["model_active_units"], 0)

    def test_failed_runtime_is_metered_and_released(self):
        failing = TestRuntimeAdapter(fail=True)
        registry = ModelRuntimeRegistry()
        registry.register("cryptic-model", "rev-0001", failing)
        service = TenantModelService(self.authority, registry, clock=lambda: 150)
        with self.assertRaisesRegex(ModelRuntimeError, "model_inference_failed"):
            service.infer(
                "tenant-a", "request-failed", "cryptic-model", "hello",
                deadline_at=200,
            )
        record = self.authority.usage_records("tenant-a")[0]
        self.assertEqual(record["status"], "failed")
        self.assertEqual(record["error_code"], "provider_unavailable")
        self.assertEqual(self.scheduler.status()["model_active_units"], 0)

    def test_invalid_deadline_is_rejected_before_request_claim(self):
        with self.assertRaisesRegex(ModelRuntimeError, "deadline_invalid"):
            self.service.infer(
                "tenant-a", "request-bad-deadline", "cryptic-model", "hello",
                deadline_at=1001,
            )
        with self.assertRaisesRegex(TenantContractError, "request_not_found"):
            self.authority.finish_request(
                "request-bad-deadline", tenant_id="tenant-a", status="REJECTED",
                error_code="should_not_exist",
            )

    def test_ollama_adapter_restricts_remote_hosts_and_unencrypted_http(self):
        revision = "a" * 64
        with self.assertRaisesRegex(ModelRuntimeError, "ollama_host_not_allowlisted"):
            OllamaRuntimeAdapter(
                base_url="https://ollama.example.net",
                model_name="cryptic-model",
                expected_revision=revision,
            )
        with self.assertRaisesRegex(ModelRuntimeError, "remote_ollama_requires_https"):
            OllamaRuntimeAdapter(
                base_url="http://ollama.internal",
                model_name="cryptic-model",
                expected_revision=revision,
                allowed_hosts=("ollama.internal",),
            )
        adapter = OllamaRuntimeAdapter(
            base_url="http://127.0.0.1:11434",
            model_name="cryptic-model",
            expected_revision=revision,
        )
        self.assertEqual(adapter.expected_revision, revision)


class LiveOllamaRuntimeTests(unittest.TestCase):
    @unittest.skipUnless(
        os.environ.get("CRYPTIC_OLLAMA_BASE_URL")
        and os.environ.get("CRYPTIC_OLLAMA_MODEL")
        and os.environ.get("CRYPTIC_OLLAMA_DIGEST"),
        "configure CRYPTIC_OLLAMA_BASE_URL, CRYPTIC_OLLAMA_MODEL and CRYPTIC_OLLAMA_DIGEST for live Ollama verification",
    )
    def test_live_digest_pinned_ollama_inference(self):
        allowed_hosts = tuple(
            item.strip()
            for item in os.environ.get(
                "CRYPTIC_OLLAMA_ALLOWED_HOSTS", "127.0.0.1,localhost,::1"
            ).split(",")
            if item.strip()
        )
        adapter = OllamaRuntimeAdapter(
            base_url=os.environ["CRYPTIC_OLLAMA_BASE_URL"],
            model_name=os.environ["CRYPTIC_OLLAMA_MODEL"],
            expected_revision=os.environ["CRYPTIC_OLLAMA_DIGEST"],
            allowed_hosts=allowed_hosts,
            timeout_seconds=180,
        )
        self.assertEqual(adapter.verify_revision(), os.environ["CRYPTIC_OLLAMA_DIGEST"])
        response = adapter.infer(
            "Reply with the exact token CRYPTIC_READY.",
            max_output_tokens=16,
            temperature=0.0,
        )
        self.assertTrue(response.text.strip())
        self.assertEqual(response.model_revision, os.environ["CRYPTIC_OLLAMA_DIGEST"])


if __name__ == "__main__":
    unittest.main()
