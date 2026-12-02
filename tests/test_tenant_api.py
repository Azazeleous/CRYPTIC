"""mTLS tenant API integration tests using real certificate fingerprints."""
import hashlib
import io
import json
import os
import ssl
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.mining.model_runtime import (
    ModelResponse,
    ModelRuntimeRegistry,
    TenantModelService,
)
from src.mining.tenant_api import MTLSTenantAuthenticator, TenantWSGI
from src.mining.tenant_contracts import Ed25519ContractKeyring, TenantContractAuthority
from src.mining.tenant_qos import TenantLease, TenantQoSScheduler


class TestRuntimeAdapter:
    def verify_revision(self):
        return "rev-0001"

    def infer(self, prompt, *, max_output_tokens, temperature, timeout_seconds=None):
        text = "tenant-scoped response"
        return ModelResponse(
            text=text, provider="test-adapter", model_revision="rev-0001",
            input_tokens=3, output_tokens=4, latency_ms=12,
            bytes_in=len(prompt.encode()), bytes_out=len(text.encode()),
        )


def make_client_certificate(common_name):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    pem = certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")
    der = ssl.PEM_cert_to_DER_cert(pem)
    return pem, hashlib.sha256(der).hexdigest()


class TenantWSGITests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        database = os.path.join(self.tempdir.name, "tenant-api.sqlite3")
        private = Ed25519PrivateKey.generate()
        keyring = Ed25519ContractKeyring(
            public_keys={"tenant-key": private.public_key()},
            private_keys={"tenant-key": private},
        )
        scheduler = TenantQoSScheduler(
            model_capacity_units=4,
            cryptic_assistance_capacity_units=1,
        )
        self.authority = TenantContractAuthority(database, scheduler, keyring)
        lease = TenantLease(
            tenant_id="tenant-a", lease_id="lease-a",
            model_id="cryptic-model", model_revision="rev-0001",
            starts_at=100, expires_at=1000, reserved_units=2, burst_units=1,
            max_concurrent_requests=2, cryptic_assistance_enabled=False,
            assistance_units_per_request=0,
        )
        envelope = self.authority.issue_contract(
            "contract-a", lease, issued_at=120, key_id="tenant-key",
        )
        self.authority.register_signed_contract(envelope)

        registry = ModelRuntimeRegistry()
        registry.register("cryptic-model", "rev-0001", TestRuntimeAdapter())
        service = TenantModelService(self.authority, registry, clock=lambda: 150)

        self.cert_a, fingerprint_a = make_client_certificate("tenant-a")
        self.cert_unknown, _ = make_client_certificate("unknown-tenant")
        authenticator = MTLSTenantAuthenticator({fingerprint_a: "tenant-a"})
        self.app = TenantWSGI(authenticator, self.authority, service)

    def tearDown(self):
        self.tempdir.cleanup()

    def call(self, method, path, *, cert=None, body=None, query="", extra=None):
        raw = b"" if body is None else json.dumps(body).encode("utf-8")
        environ = {
            "REQUEST_METHOD": method,
            "PATH_INFO": path,
            "QUERY_STRING": query,
            "CONTENT_TYPE": "application/json",
            "CONTENT_LENGTH": str(len(raw)),
            "wsgi.input": io.BytesIO(raw),
            "SSL_CLIENT_VERIFY": "SUCCESS" if cert else "NONE",
            "SSL_CLIENT_CERT": cert or "",
        }
        if extra:
            environ.update(extra)
        captured = {}
        response = self.app(environ, lambda status, headers: captured.update(
            status=status, headers=headers,
        ))
        return int(captured["status"].split(" ", 1)[0]), json.loads(b"".join(response))

    def test_verified_certificate_resolves_only_its_tenant_contract(self):
        status, result = self.call(
            "GET", "/v1/tenant/contracts", cert=self.cert_a,
            extra={"HTTP_X_TENANT_ID": "tenant-b"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(result["tenant_id"], "tenant-a")
        self.assertEqual(len(result["contracts"]), 1)
        self.assertEqual(result["contracts"][0]["model_id"], "cryptic-model")

    def test_inference_and_usage_are_scoped_to_authenticated_certificate(self):
        status, result = self.call(
            "POST", "/v1/tenant/infer", cert=self.cert_a,
            body={
                "request_id": "api-request-1",
                "model_id": "cryptic-model",
                "prompt": "hello from tenant A",
                "max_output_tokens": 32,
                "temperature": 0.1,
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(result["tenant_id"], "tenant-a")
        self.assertEqual(result["text"], "tenant-scoped response")

        usage_status, usage = self.call(
            "GET", "/v1/tenant/usage", cert=self.cert_a,
        )
        self.assertEqual(usage_status, 200)
        self.assertEqual(len(usage["usage"]), 1)
        self.assertEqual(usage["usage"][0]["tenant_id"], "tenant-a")

    def test_tenant_id_body_spoof_is_rejected(self):
        status, result = self.call(
            "POST", "/v1/tenant/infer", cert=self.cert_a,
            body={
                "tenant_id": "tenant-b",
                "request_id": "spoofed-request",
                "model_id": "cryptic-model",
                "prompt": "not allowed",
            },
        )
        self.assertEqual(status, 400)
        self.assertEqual(result["error"], "request_fields_invalid")

    def test_missing_or_unrecognized_client_certificate_is_rejected(self):
        status, result = self.call("GET", "/v1/tenant/contracts")
        self.assertEqual(status, 401)
        self.assertEqual(result["error"], "verified_client_certificate_required")

        status, result = self.call(
            "GET", "/v1/tenant/contracts", cert=self.cert_unknown,
        )
        self.assertEqual(status, 401)
        self.assertEqual(result["error"], "tenant_certificate_unrecognized")

    def test_duplicate_request_id_returns_conflict(self):
        body = {
            "request_id": "api-request-replay",
            "model_id": "cryptic-model",
            "prompt": "first request",
        }
        first_status, _ = self.call(
            "POST", "/v1/tenant/infer", cert=self.cert_a, body=body,
        )
        replay_status, replay = self.call(
            "POST", "/v1/tenant/infer", cert=self.cert_a, body=body,
        )
        self.assertEqual(first_status, 200)
        self.assertEqual(replay_status, 409)
        self.assertEqual(replay["error"], "request_id_replayed")


if __name__ == "__main__":
    unittest.main()
