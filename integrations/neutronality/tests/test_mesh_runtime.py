import unittest
from integrations.neutronality.mesh_runtime import canonical, encrypt_payload, decrypt_payload, ALLOWED_TYPES

class MeshRuntimeTests(unittest.TestCase):
    def test_canonical_json_is_stable(self):
        self.assertEqual(canonical({"b":2,"a":1}),canonical({"a":1,"b":2}))
    def test_aes_gcm_round_trip(self):
        aad=b"test-context";nonce,ciphertext=encrypt_payload({"event":"pulse","n":7},aad)
        self.assertEqual(decrypt_payload(nonce,ciphertext,aad),{"event":"pulse","n":7})
    def test_aes_gcm_rejects_tampering(self):
        aad=b"test-context";nonce,ciphertext=encrypt_payload({"event":"pulse"},aad)
        changed=("0" if ciphertext[0]!="0" else "1")+ciphertext[1:]
        with self.assertRaises(Exception):decrypt_payload(nonce,changed,aad)
    def test_allowlist_is_explicit(self):
        self.assertIn("raven.emit",ALLOWED_TYPES);self.assertNotIn("shell.exec",ALLOWED_TYPES)

if __name__=="__main__":unittest.main()
