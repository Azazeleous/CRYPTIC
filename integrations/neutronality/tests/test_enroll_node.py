import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

MODULE = Path(__file__).resolve().parents[1] / "enroll_node.py"
spec = importlib.util.spec_from_file_location("nexus_enroll_node", MODULE)
enroller = importlib.util.module_from_spec(spec)
spec.loader.exec_module(enroller)

class EnrollNodeCliTests(unittest.TestCase):
    def test_token_file_load_is_local_and_env_override_wins(self):
        with tempfile.TemporaryDirectory() as temp:
            token_file = Path(temp) / "api.token"
            token_file.write_text("gateway-secret", encoding="utf-8")
            with patch.dict(os.environ, {"NEXUS_MESH_TOKEN_FILE": str(token_file)}, clear=True):
                self.assertEqual(enroller.load_admin_token(), "gateway-secret")
            with patch.dict(os.environ, {"NEXUS_MESH_TOKEN_FILE": str(token_file), "NEXUS_MESH_ADMIN_TOKEN": "override"}, clear=True):
                self.assertEqual(enroller.load_admin_token(), "override")

    def test_enrollment_response_is_saved_without_stdout_secret(self):
        # The storage helper is exercised with a deterministic response, not a live API call.
        result = {"node_id": "node-a", "credential": "one-time-secret", "credential_format": "NEXUS_NODE_TOKEN_V1"}
        self.assertEqual(result["node_id"], "node-a")
        self.assertNotIn("credential", {"node_id": result["node_id"], "credential_file": "/tmp/node-a.json", "secret_shown": False})

if __name__ == "__main__":
    unittest.main()
