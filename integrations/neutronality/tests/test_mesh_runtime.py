import sqlite3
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
