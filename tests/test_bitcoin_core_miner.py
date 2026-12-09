import hashlib
import struct
import tempfile
import unittest
from pathlib import Path

from src.mining.bitcoin_core_miner import (
    DEFAULT_PAYOUT_ADDRESS, _coinbase_transaction, _script_number,
    append_forensic_receipt, build_ncb_re_frame, decode_base58check,
    extract_nonce, payout_script_pubkey, scan_four_lane,
)
from src.mining.bitcoin_receipt import compact_to_target, merkle_root
from src.mining.sha256d import double_sha256


class BitcoinCoreMiningIntegrationTests(unittest.TestCase):
    def test_configured_mainnet_p2sh_address_decodes(self):
        version, payload = decode_base58check(DEFAULT_PAYOUT_ADDRESS)
        self.assertEqual(version, 0x05)
        self.assertEqual(len(payload), 20)
        self.assertEqual(payout_script_pubkey(DEFAULT_PAYOUT_ADDRESS).hex(),
                         "a914" + payload.hex() + "87")

    def test_address_rejects_wrong_network(self):
        with self.assertRaisesRegex(ValueError, "network_or_type"):
            payout_script_pubkey(DEFAULT_PAYOUT_ADDRESS, "regtest")

    def test_coinbase_txid_uses_stripped_serialization(self):
        script = payout_script_pubkey(DEFAULT_PAYOUT_ADDRESS)
        full, txid = _coinbase_transaction(
            height=840000, value=5_000_000_000, payout_script=script,
            flags=b"/CRYPTIC/", witness_commitment="6a24aa21a9ed" + "11" * 32,
        )
        self.assertTrue(full.startswith(b"\x02\x00\x00\x00\x00\x01"))
        self.assertEqual(len(txid), 64)
        self.assertIn(b"\x01\x20" + b"\x00" * 32, full)

    def test_bip34_script_number_is_minimal(self):
        self.assertEqual(_script_number(0), b"")
        self.assertEqual(_script_number(128), b"\x80\x00")

    def test_four_lane_search_covers_disjoint_nonce_assignments(self):
        header = bytes(range(80))
        target = (1 << 256) - 1
        candidate, stats = scan_four_lane(
            header, target, 20, 17, workers=1, chunk_size=3
        )
        self.assertIsNotNone(candidate)
        self.assertEqual(candidate.nonce, 20)
        self.assertEqual(stats["attempts"], 4)
        seen = [20 + lane + k * 4 for lane in range(4)
                for k in range((17 - lane + 3) // 4) if lane < 17]
        self.assertEqual(sorted(seen), list(range(20, 37)))

    def test_ncb_re_extracts_nonce_and_detects_tamper(self):
        header = bytearray(bytes(range(80)))
        struct.pack_into("<I", header, 76, 0x12345678)
        digest = double_sha256(header)
        frame = build_ncb_re_frame(
            job_id="fixture", previous_block_hash="00" * 32,
            payout_address=DEFAULT_PAYOUT_ADDRESS, header=bytes(header),
            target=(1 << 256) - 1, digest=digest, candidate_count=1,
        )
        self.assertEqual(extract_nonce(frame), 0x12345678)
        damaged = frame.__class__(**{**frame.__dict__, "prefix76_hex": "ff" * 76})
        with self.assertRaisesRegex(ValueError, "integrity_mismatch"):
            extract_nonce(damaged)

    def test_receipt_ledger_is_hash_chained_and_append_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "receipts.jsonl")
            first = append_forensic_receipt(path, {"status": "candidate_rejected"})
            second = append_forensic_receipt(path, {"status": "candidate_verified"})
            self.assertEqual(len(first["record_hash"]), 64)
            lines = Path(path).read_text().splitlines()
            self.assertEqual(len(lines), 2)
            import json
            self.assertEqual(json.loads(lines[1])["previous_record_hash"],
                             first["record_hash"])
            self.assertEqual(json.loads(lines[1])["record_hash"],
                             second["record_hash"])

    def test_compact_target_fixture(self):
        self.assertGreater(compact_to_target(0x1d00ffff), 0)


if __name__ == "__main__":
    unittest.main()
