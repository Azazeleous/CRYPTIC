import hashlib
import hmac
import time
import unittest

from src.device.cryptic_mesh_agent import CrypticMeshAgent, _b64u, _json
from src.device.usb_sha256d_gateway import GatewayError


class CrypticMeshEnvelopeTests(unittest.TestCase):
    def setUp(self):
        self.secret = "a" * 48
        self.agent = CrypticMeshAgent(
            base_url="https://cryptic-sos-mesh.saytyarnornglorei.workers.dev",
            agent_id="usb-miner-host",
            secret=self.secret,
            controller=None,
        )

    def envelope(self):
        payload = {"action":"cryptic.mining.job","arguments":{"job":{"job_id":"job-1"}}}
        unsigned = {
            "version":"cryptic-mesh/1",
            "message_id":"job-1",
            "correlation_id":"corr-1",
            "origin":"sos-aistudio",
            "destination":"usb-miner-host",
            "issued_at":int(time.time()),
            "expires_at":int(time.time())+60,
            "nonce":"nonce-12345678901234567890",
            "hop_count":1,
            "max_hops":8,
            "payload_sha256":_b64u(hashlib.sha256(_json(payload)).digest()),
            "payload":payload,
            "last_hop":"usb-miner-host",
        }
        signature=hmac.new(self.secret.encode(),_json(unsigned),hashlib.sha256).digest()
        return {**unsigned,"edge_signature":_b64u(signature)}

    def test_valid_worker_envelope_signature_and_payload_hash(self):
        self.agent._verify_envelope(self.envelope())

    def test_tampered_payload_is_rejected(self):
        envelope=self.envelope()
        envelope["payload"]["action"]="nexus.echo"
        with self.assertRaisesRegex(Exception,"mesh_envelope_signature_invalid"):
            self.agent._verify_envelope(envelope)


if __name__=="__main__":
    unittest.main()
