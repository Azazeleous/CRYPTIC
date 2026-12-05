import hashlib
import unittest

from src.mining.presets import PRESETS, PoolEndpoint, StratumV1Client, get_preset, hash_header, verify_pow
from src.mining.presets.kernels import KernelError
from src.mining.presets.providers import PoolTransportError


class MiningPresetTests(unittest.TestCase):
    def setUp(self):
        self.header = bytes(range(80))

    def test_catalog_contains_supported_pow_and_non_pow_networks(self):
        self.assertEqual(get_preset("bitcoin").algorithm, "sha256d")
        self.assertEqual(get_preset("litecoin").algorithm, "scrypt-1024-1-1")
        self.assertEqual(get_preset("dogecoin").merged_mining, True)
        self.assertEqual(get_preset("monero").kernel, "external")
        self.assertEqual(get_preset("ethereum").kernel, "disabled")
        self.assertEqual(len(PRESETS), 11)

    def test_bitcoin_sha256d_matches_reference_kernel(self):
        preset = get_preset("bitcoin")
        actual = hash_header(preset, self.header, 0x12345678)
        mutated = self.header[:76] + bytes.fromhex("78563412")
        expected = hashlib.sha256(hashlib.sha256(mutated).digest()).digest()
        self.assertEqual(actual, expected)

    def test_litecoin_scrypt_matches_reference_parameters(self):
        preset = get_preset("litecoin")
        nonce = 0x01020304
        actual = hash_header(preset, self.header, nonce)
        work = self.header[:76] + nonce.to_bytes(4, "little")
        expected = hashlib.scrypt(work, salt=work, n=1024, r=1, p=1, maxmem=32 * 1024 * 1024, dklen=32)
        self.assertEqual(actual, expected)

    def test_pow_verification_uses_preset_digest_endianness(self):
        result = verify_pow(get_preset("bitcoin"), self.header, 1, (1 << 256) - 1)
        self.assertTrue(result["accepted"])
        self.assertEqual(result["value"], int(result["digest"], 16) if False else int.from_bytes(bytes.fromhex(result["digest"]), "little"))

    def test_external_algorithms_fail_closed(self):
        with self.assertRaisesRegex(KernelError, "coin_requires_external_header_adapter"):
            hash_header(get_preset("monero"), self.header, 1)

    def test_nonce_and_header_bounds(self):
        with self.assertRaisesRegex(KernelError, "header_size_invalid"):
            hash_header(get_preset("bitcoin"), b"short", 1)
        with self.assertRaisesRegex(KernelError, "nonce_out_of_range"):
            hash_header(get_preset("bitcoin"), self.header, 1 << 32)

    def test_pool_transport_requires_tls_and_supported_protocol(self):
        with self.assertRaisesRegex(PoolTransportError, "plaintext_pool_transport_disabled"):
            PoolEndpoint("pool-a", "stratum-v1", "localhost", 3333, "POOL_USER", "POOL_PASS", tls=False).validate()
        with self.assertRaisesRegex(PoolTransportError, "protocol_runtime_not_available"):
            PoolEndpoint("pool-b", "stratum-v2", "localhost", 3333, "POOL_USER", "POOL_PASS").validate()


if __name__ == "__main__":
    unittest.main()
