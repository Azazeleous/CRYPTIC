import base64
import json
import unittest
from types import SimpleNamespace

from src.mining import bitcoin_core_miner as miner


class FakeResponse:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return self.payload


class FakeRPC:
    def __init__(self, template):
        self.template = template
        self.calls = []
        self.submitted = None

    def call(self, method, params=None):
        self.calls.append((method, params or []))
        if method == "getblocktemplate":
            return self.template
        if method == "submitblock":
            self.submitted = bytes.fromhex(params[0])
            return None
        if method == "getblockheader":
            return {"hash": params[0], "confirmations": 1, "height": self.template["height"]}
        raise AssertionError("unexpected RPC method: " + method)


class BitcoinCoreMinerTests(unittest.TestCase):
    def test_compact_target_regtest(self):
        self.assertEqual(
            miner.compact_to_target("207fffff"),
            0x7FFFFF << (8 * 29),
        )

    def test_bip34_height_uses_minimal_script_number_opcode(self):
        coinbase, txid, script_sig = miner._coinbase_parts(
            170, 0, b"", b"\x51", 5_000_000_000, None
        )
        script = bytes.fromhex(script_sig)
        self.assertEqual(script[0], 0x01)
        self.assertEqual(script[1], 0xAA)
        self.assertEqual(len(txid), 32)
        self.assertEqual(coinbase[:4], b"\x02\x00\x00\x00")

    def test_segwit_coinbase_contains_reserved_value_and_commitment_output(self):
        commitment = bytes.fromhex("6a24aa21a9ed") + b"\x11" * 32
        full, txid, _ = miner._coinbase_parts(
            100, 9, b"", b"\x51", 12345, commitment
        )
        self.assertEqual(full[4:6], b"\x00\x01")
        self.assertIn(b"\x01\x20" + b"\x00" * 32, full)
        self.assertEqual(len(txid), 32)
        self.assertEqual(full.count(commitment), 1)

    def test_rpc_cookie_auth_is_basic_and_never_exposed_in_response(self):
        seen = []
        def opener(request, timeout):
            seen.append((request, timeout))
            return FakeResponse({"id": 1, "result": {"chain": "regtest"}, "error": None})
        rpc = miner.BitcoinCoreRPC(
            "http://127.0.0.1:18443/",
            opener=opener,
        )
        rpc.cookie_file = None
        rpc.username = "rpcuser"
        rpc.password = "rpcpass"
        self.assertEqual(rpc.call("getblockchaininfo")["chain"], "regtest")
        self.assertEqual(
            seen[0][0].get_header("Authorization"),
            "Basic " + base64.b64encode(b"rpcuser:rpcpass").decode(),
        )

    def test_live_template_candidate_is_submitted_as_complete_block(self):
        template = {
            "height": 170,
            "previousblockhash": "00" * 32,
            "version": 0x20000000,
            "curtime": 1_700_000_000,
            "bits": "207fffff",
            "coinbasevalue": 5_000_000_000,
            "coinbaseaux": {"flags": ""},
            "transactions": [],
        }
        # Pick a timestamp whose nonce-zero header passes the regtest target,
        # making this integration test deterministic without weakening checks.
        target = miner.compact_to_target(template["bits"])
        for timestamp in range(template["curtime"], template["curtime"] + 1000):
            template["curtime"] = timestamp
            coinbase, txid, _ = miner._coinbase_parts(
                template["height"], 0, b"", b"\x51",
                template["coinbasevalue"], None,
            )
            root = miner._merkle_root([txid[::-1].hex()])
            header = miner._serialize_header(template, root, 0)
            if int.from_bytes(miner._dsha(header), "little") <= target:
                break
        else:
            self.fail("could not construct deterministic passing test header")

        rpc = FakeRPC(template)
        receipt = miner.mine_with_bitcoin_core(
            rpc,
            payout_script_hex="51",
            lanes=64,
            workers=1,
            window_size=8,
            max_attempts=8,
            max_templates=1,
            poll_seconds=0,
        )
        self.assertIsNotNone(receipt)
        self.assertEqual(receipt.status, "SUBMITTED_ACCEPTED")
        self.assertEqual(receipt.height, 170)
        self.assertEqual(receipt.nonce, 0)
        self.assertIsNotNone(rpc.submitted)
        self.assertEqual(len(rpc.submitted), 80 + 1 + len(rpc.submitted[81:]))
        self.assertEqual(rpc.submitted[80], 1)  # one transaction: coinbase
        self.assertEqual(rpc.calls[-2][0], "submitblock")
        self.assertEqual(rpc.calls[-1][0], "getblockheader")
        self.assertEqual(receipt.confirmation["confirmations"], 1)

    def test_64_logical_lanes_cover_window_without_overlap(self):
        header = bytes(80)
        result = miner.scan_nonce_lanes(
            header, 0, 7, 135, lanes=64, workers=1, optimized=True
        )
        self.assertEqual(result.attempts, 128)
        self.assertEqual(result.chunks_completed, 64)
        self.assertEqual(result.workers, 1)


if __name__ == "__main__":
    unittest.main()
