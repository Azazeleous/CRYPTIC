import unittest

from src.mining.sha256d_audit import (
    audit_sha256d_end_of_block_bitflips,
    sha256_padding_layout,
)


class SHA256DEndOfBlockAuditTests(unittest.TestCase):
    def test_padding_layout_for_bitcoin_header_and_second_hash(self):
        first = sha256_padding_layout(80)
        second = sha256_padding_layout(32)
        self.assertEqual(first["compression_blocks"], 2)
        self.assertEqual(first["message_bit_length"], 640)
        self.assertEqual(first["length_field_hex"], (640).to_bytes(8, "big").hex())
        self.assertEqual(second["compression_blocks"], 1)
        self.assertEqual(second["message_bit_length"], 256)

    def test_all_serialized_header_bits_are_audited(self):
        report = audit_sha256d_end_of_block_bitflips(bytes(range(80)), 1337)
        self.assertEqual(report["input_bits_tested"], 640)
        self.assertEqual(report["changed_digest_count"] + report["unchanged_digest_count"], 640)
        self.assertEqual(report["unchanged_digest_count"], 0)
        self.assertEqual(report["total_compression_blocks"], 3)
        self.assertTrue(report["padding_layout_valid"])
        self.assertTrue(report["diagnostic_only"])


if __name__ == "__main__":
    unittest.main()
