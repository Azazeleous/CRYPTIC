import unittest

from src.mining.viabtc_stratum import (
    DIFF1_TARGET,
    StratumError,
    _merkle_root,
    build_coinbase,
    build_header,
    share_target,
)


class ViaBTCStratumTests(unittest.TestCase):
    def test_coinbase_inserts_extranonces_between_pool_fragments(self):
        coinbase = build_coinbase("0102", "aabb", bytes.fromhex("00000001"), "0304")
        self.assertEqual(coinbase, bytes.fromhex("0102aabb000000010304"))

    def test_merkle_root_is_double_sha256_of_coinbase_without_branches(self):
        coinbase = bytes.fromhex("01020304")
        self.assertEqual(_merkle_root(coinbase, []), __import__("hashlib").sha256(
            __import__("hashlib").sha256(coinbase).digest()
        ).digest())

    def test_stratum_header_is_exactly_80_bytes_and_nonce_is_little_endian(self):
        header = build_header(
            version_hex="20000000",
            prevhash_hex="00" * 32,
            merkle_root_wire=bytes.fromhex("11" * 32),
            ntime_hex="65a1b2c3",
            nbits_hex="1d00ffff",
            nonce=0x12345678,
        )
        self.assertEqual(len(header), 80)
        self.assertEqual(header[:4], bytes.fromhex("00000020"))
        self.assertEqual(header[76:80], bytes.fromhex("78563412"))

    def test_prevhash_is_word_swapped_for_header_wire_order(self):
        encoded = "".join(f"{i:02x}" for i in range(32))
        header = build_header(
            version_hex="20000000",
            prevhash_hex=encoded,
            merkle_root_wire=bytes(32),
            ntime_hex="00000001",
            nbits_hex="1d00ffff",
            nonce=0,
        )
        self.assertEqual(header[4:12], bytes.fromhex("0302010007060504"))

    def test_pool_difficulty_maps_to_share_target(self):
        self.assertEqual(share_target(1.0), DIFF1_TARGET)
        self.assertEqual(share_target(2.0), DIFF1_TARGET // 2)

    def test_rejects_nonpositive_pool_difficulty(self):
        with self.assertRaises(StratumError):
            share_target(0)


if __name__ == "__main__":
    unittest.main()
