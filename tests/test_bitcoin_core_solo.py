import tempfile
import unittest
from pathlib import Path

from src.mining.bitcoin_core_solo import (
    BitcoinCoreRPC,
    HashChainLedger,
    SoloConfig,
    SoloMiningError,
    build_coinbase,
    build_header,
    compact_size,
    merkle_root_internal,
    push_data,
    script_number,
)


class BitcoinCoreSoloPrimitiveTests(unittest.TestCase):
    def test_compact_size_boundaries(self):
        self.assertEqual(compact_size(252), b"\xfc")
        self.assertEqual(compact_size(253), b"\xfd\xfd\x00")
        self.assertEqual(compact_size(65536), b"\xfe\x00\x00\x01\x00")

    def test_bip34_height_script_number_encoding(self):
        self.assertEqual(script_number(0), b"")
        self.assertEqual(script_number(1), b"\x01")
        self.assertEqual(script_number(128), b"\x80\x00")
        self.assertEqual(push_data(script_number(1)), b"\x01\x01")

    def test_coinbase_stripped_and_witness_serializations(self):
        plain = build_coinbase(
            height=840000, value_sats=312500000,
            payout_script=bytes.fromhex("51"), extranonce=7,
        )
        commitment = bytes.fromhex("6a24aa21a9ed") + (b"\x11" * 32)
        segwit = build_coinbase(
            height=840000, value_sats=312500000,
            payout_script=bytes.fromhex("51"), extranonce=7,
            witness_commitment_script=commitment,
        )
        self.assertEqual(plain.full, plain.stripped)
        self.assertNotEqual(segwit.full, segwit.stripped)
        self.assertEqual(segwit.full[4:6], b"\x00\x01")
        self.assertEqual(len(segwit.txid_internal), 32)

    def test_merkle_root_is_internal_byte_order(self):
        txid = "11" * 32
        self.assertEqual(merkle_root_internal([txid]), bytes.fromhex(txid)[::-1])

    def test_header_is_exactly_80_bytes_and_nonce_is_little_endian(self):
        template = {
            "previousblockhash": "00" * 32,
            "version": 1,
            "bits": "207fffff",
        }
        header = build_header(template, b"\x22" * 32, 1234567890, 0x12345678)
        self.assertEqual(len(header), 80)
        self.assertEqual(header[-4:], b"\x78\x56\x34\x12")

    def test_rpc_rejects_remote_cleartext_and_accepts_loopback(self):
        with self.assertRaises(SoloMiningError):
            BitcoinCoreRPC("http://192.0.2.1:8332")
        client = BitcoinCoreRPC("http://127.0.0.1:8332")
        self.assertEqual(client.url, "http://127.0.0.1:8332")

    def test_config_requires_explicit_payout_address(self):
        with self.assertRaises(SoloMiningError):
            SoloConfig().validate()

    def test_hash_chained_ledger_detects_tampering(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "receipts.jsonl"
            ledger = HashChainLedger(path)
            first = ledger.append({"event": "test", "height": 1})
            second = ledger.append({"event": "test", "height": 2})
            self.assertEqual(ledger.verify(), second["record_hash"])
            lines = path.read_text(encoding="utf-8").splitlines()
            lines[0] = lines[0].replace('"height":1', '"height":9')
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            with self.assertRaises(SoloMiningError):
                ledger.verify()


if __name__ == "__main__":
    unittest.main()
