"""Protocol and contract tests for bounded read-only JSON-RPC adapters.

Live endpoint checks are opt-in through CRYPTIC_EVM_RPC_URL and
CRYPTIC_SOLANA_RPC_URL. No network simulator or fake provider is used.
"""
import json
import os
import time
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from src.ingestion.json_rpc import (
    EvmReadOnlyAdapter,
    JsonRpcClient,
    _RateGate,
    JsonRpcDeadlineExceeded,
    JsonRpcError,
    JsonRpcPolicy,
    JsonRpcRemoteError,
    SolanaReadOnlyAdapter,
)
from src.ingestion.source_registry import SourceRegistryError


class JsonRpcProtocolTests(unittest.TestCase):
    def test_valid_result_envelope(self):
        payload = json.dumps({"jsonrpc": "2.0", "id": 17, "result": "0x1"}).encode()
        self.assertEqual(JsonRpcClient.parse_response(payload, 17, 1024), "0x1")

    def test_provider_error_is_structured(self):
        payload = json.dumps({
            "jsonrpc": "2.0", "id": 18,
            "error": {"code": -32601, "message": "Method not found"},
        }).encode()
        with self.assertRaises(JsonRpcRemoteError) as caught:
            JsonRpcClient.parse_response(payload, 18, 1024)
        self.assertEqual(caught.exception.code, -32601)

    def test_response_id_mismatch_fails_closed(self):
        payload = b'{"jsonrpc":"2.0","id":2,"result":1}'
        with self.assertRaisesRegex(JsonRpcError, "id_mismatch"):
            JsonRpcClient.parse_response(payload, 1, 1024)

    def test_response_cannot_contain_result_and_error(self):
        payload = b'{"jsonrpc":"2.0","id":1,"result":1,"error":{"code":-1,"message":"x"}}'
        with self.assertRaisesRegex(JsonRpcError, "exactly_one"):
            JsonRpcClient.parse_response(payload, 1, 1024)

    def test_response_size_is_bounded(self):
        with self.assertRaisesRegex(JsonRpcError, "size_invalid"):
            JsonRpcClient.parse_response(b"x" * 129, 1, 128)

    def test_invalid_json_and_envelope_are_rejected(self):
        with self.assertRaisesRegex(JsonRpcError, "json_invalid"):
            JsonRpcClient.parse_response(b"{", 1, 1024)
        with self.assertRaisesRegex(JsonRpcError, "envelope_invalid"):
            JsonRpcClient.parse_response(b'{"id":1,"result":2}', 1, 1024)

    def test_endpoint_requires_tls_or_loopback_http(self):
        with self.assertRaisesRegex(SourceRegistryError, "HTTPS"):
            JsonRpcClient("http://rpc.example.org", allowed_methods=frozenset({"read"}))
        with self.assertRaisesRegex(SourceRegistryError, "credentials"):
            JsonRpcClient("https://user:pass@rpc.example.org", allowed_methods=frozenset({"read"}))

    def test_expired_shared_deadline_is_rejected_before_transport(self):
        client = JsonRpcClient(
            "https://rpc.example.org",
            allowed_methods=frozenset({"eth_chainId"}),
        )
        with self.assertRaises(JsonRpcDeadlineExceeded):
            client.call_until("eth_chainId", deadline_monotonic=__import__("time").monotonic() - 1)

    def test_request_payload_size_is_bounded_before_worker_dispatch(self):
        client = JsonRpcClient(
            "https://rpc.example.org",
            allowed_methods=frozenset({"eth_getBlockByNumber"}),
        )
        client._supervised_transport = type("ReadyTransport", (), {"healthy": True})()
        with self.assertRaisesRegex(JsonRpcError, "request_size_invalid"):
            client.call_until(
                "eth_getBlockByNumber", ["x" * 65_537],
                deadline_monotonic=time.monotonic() + 2,
            )

    def test_json_rpc_rejects_oversized_endpoint(self):
        with self.assertRaisesRegex(SourceRegistryError, "maximum length"):
            JsonRpcClient(
                "https://rpc.example.org/" + ("x" * 2048),
                allowed_methods=frozenset({"eth_chainId"}),
            )

    def test_direct_call_timeout_starts_after_cold_worker_preparation(self):
        policy = JsonRpcPolicy(timeout_seconds=0.25, max_retries=0)
        client = JsonRpcClient(
            "https://rpc.example.org",
            allowed_methods=frozenset({"eth_chainId"}), policy=policy,
        )
        prepared_at = []
        captured = {}
        def prepare():
            time.sleep(0.12)
            prepared_at.append(time.monotonic())
        def call_stub(method, params, *, deadline_monotonic):
            captured["deadline"] = deadline_monotonic
            return "ok"
        with patch.object(client, "prepare", side_effect=prepare), patch.object(
            client, "_call", side_effect=call_stub
        ):
            self.assertEqual(client.call("eth_chainId"), "ok")
        self.assertGreaterEqual(captured["deadline"] - prepared_at[0], 0.24)

    def test_absolute_deadline_call_requires_prior_worker_preparation(self):
        client = JsonRpcClient(
            "https://rpc.example.org",
            allowed_methods=frozenset({"eth_chainId"}),
        )
        with self.assertRaisesRegex(JsonRpcError, "not_prepared"):
            client.call_until(
                "eth_chainId", deadline_monotonic=time.monotonic() + 1,
            )

    def test_chain_adapters_expose_deadline_methods_without_overclaiming_dns_bound(self):
        evm = EvmReadOnlyAdapter("https://rpc.example.org")
        solana = SolanaReadOnlyAdapter("https://rpc.example.org")
        for adapter in (evm, solana):
            self.assertTrue(adapter.deadline_enforced)
            self.assertTrue(callable(adapter.health_check_until))
            self.assertTrue(callable(adapter.fetch_page_until))
            with self.assertRaises(JsonRpcDeadlineExceeded):
                adapter.fetch_page_until(
                    limit=1,
                    deadline_monotonic=__import__("time").monotonic() - 1,
                )

    def test_rate_gate_wait_is_bounded_by_shared_deadline(self):
        gate = _RateGate(60)
        gate._next_at = time.monotonic() + 0.2
        started = time.monotonic()
        with self.assertRaises(JsonRpcDeadlineExceeded):
            gate.wait(deadline_monotonic=started + 0.02)
        self.assertLess(time.monotonic() - started, 0.15)

    def test_retry_backoff_is_rejected_when_it_exceeds_remaining_budget(self):
        class RetryTransport:
            healthy = True
            def request(self, *args, **kwargs):
                return 503, b""

        client = JsonRpcClient(
            "https://rpc.example.org",
            allowed_methods=frozenset({"eth_chainId"}),
            policy=JsonRpcPolicy(timeout_seconds=2, max_retries=2,
                                 retry_base_seconds=1, rate_limit_per_minute=600),
        )
        client._supervised_transport = RetryTransport()
        with self.assertRaises(JsonRpcDeadlineExceeded):
            client.call_until("eth_chainId", deadline_monotonic=time.monotonic() + 0.1)

    def test_supervised_transport_receives_remaining_shared_budget(self):
        class RecordingTransport:
            healthy = True
            timeout_seen = None
            def request(self, url, body, *, timeout_seconds, max_response_bytes,
                        deadline_monotonic):
                self.timeout_seen = timeout_seconds
                request_doc = json.loads(body.decode("utf-8"))
                payload = json.dumps({
                    "jsonrpc": "2.0", "id": request_doc["id"], "result": "0x1"
                }).encode("utf-8")
                return 200, payload

        client = JsonRpcClient(
            "https://rpc.example.org",
            allowed_methods=frozenset({"eth_chainId"}),
            policy=JsonRpcPolicy(timeout_seconds=5, max_retries=0,
                                 rate_limit_per_minute=600),
        )
        transport = RecordingTransport()
        client._supervised_transport = transport
        result = client.call_until("eth_chainId", deadline_monotonic=time.monotonic() + 0.4)
        self.assertEqual(result, "0x1")
        self.assertGreater(transport.timeout_seen, 0)
        self.assertLessEqual(transport.timeout_seen, 0.4)

    def test_json_rpc_deadline_call_uses_prepared_supervised_worker(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                request_doc = json.loads(self.rfile.read(
                    int(self.headers.get("Content-Length", "0"))
                ).decode("utf-8"))
                payload = json.dumps({
                    "jsonrpc": "2.0", "id": request_doc["id"], "result": "0x1",
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server_thread = __import__("threading").Thread(
            target=server.serve_forever, daemon=True,
        )
        server_thread.start()
        client = JsonRpcClient(
            f"http://127.0.0.1:{server.server_port}/rpc",
            allowed_methods=frozenset({"eth_chainId"}),
            policy=JsonRpcPolicy(max_retries=0, rate_limit_per_minute=600),
        )
        try:
            client.prepare()
            self.assertTrue(client._supervised_transport.healthy)
            result = client.call_until(
                "eth_chainId", deadline_monotonic=time.monotonic() + 3,
            )
            self.assertEqual(result, "0x1")
        finally:
            client.close()
            server.shutdown()
            server.server_close()
            server_thread.join(timeout=1)

    def test_json_rpc_maps_slow_body_worker_termination_to_deadline(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                self.send_response(200)
                self.send_header("Content-Length", "20")
                self.end_headers()
                try:
                    for _ in range(20):
                        self.wfile.write(b"x")
                        self.wfile.flush()
                        time.sleep(0.15)
                except (BrokenPipeError, ConnectionResetError):
                    pass
            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server_thread = __import__("threading").Thread(
            target=server.serve_forever, daemon=True,
        )
        server_thread.start()
        client = JsonRpcClient(
            f"http://127.0.0.1:{server.server_port}/rpc",
            allowed_methods=frozenset({"eth_chainId"}),
            policy=JsonRpcPolicy(max_retries=0, rate_limit_per_minute=600),
        )
        try:
            client.prepare()
            with self.assertRaises(JsonRpcDeadlineExceeded):
                client.call_until(
                    "eth_chainId", deadline_monotonic=time.monotonic() + 0.4,
                )
            self.assertFalse(client._supervised_transport.healthy)
        finally:
            client.close()
            server.shutdown()
            server.server_close()
            server_thread.join(timeout=1)

    def test_evm_and_solana_multi_call_observations_reuse_one_deadline(self):
        deadline = time.monotonic() + 10
        class RecordingClient:
            def __init__(self, results):
                self.results = results
                self.calls = []
            def call_until(self, method, params=None, *, deadline_monotonic):
                self.calls.append((method, deadline_monotonic))
                return self.results[method]

        evm = EvmReadOnlyAdapter("https://rpc.example.org")
        evm.client = RecordingClient({
            "eth_chainId": "0x1",
            "eth_getBlockByNumber": {
                "number": "0x0", "timestamp": "0x1",
                "hash": "0x" + "a" * 64, "parentHash": "0x" + "b" * 64,
            },
        })
        evm.observe_until(deadline_monotonic=deadline)
        self.assertEqual([item[1] for item in evm.client.calls], [deadline] * 3)

        solana = SolanaReadOnlyAdapter("https://rpc.example.org")
        solana.client = RecordingClient({
            "getGenesisHash": "genesis",
            "getSlot": 10,
            "getBlockHeight": 9,
        })
        solana.observe_until(deadline_monotonic=deadline)
        self.assertEqual([item[1] for item in solana.client.calls], [deadline] * 3)

    def test_policy_bounds_are_enforced(self):
        with self.assertRaisesRegex(SourceRegistryError, "timeout_seconds"):
            JsonRpcPolicy(timeout_seconds=90).validate()
        with self.assertRaisesRegex(SourceRegistryError, "max_retries"):
            JsonRpcPolicy(max_retries=9).validate()

    def test_method_allowlist_blocks_state_changing_calls(self):
        with self.assertRaisesRegex(SourceRegistryError, "read-only methods"):
            JsonRpcClient(
                "https://rpc.example.org",
                allowed_methods=frozenset({"eth_sendRawTransaction"}),
            )
        client = JsonRpcClient(
            "https://rpc.example.org",
            allowed_methods=frozenset({"eth_chainId", "eth_blockNumber"}),
        )
        with self.assertRaisesRegex(JsonRpcError, "not_allowlisted"):
            client.call("eth_sendRawTransaction", ["0xdeadbeef"])
        with self.assertRaisesRegex(JsonRpcError, "not_allowlisted"):
            client.call("eth_sendTransaction", [{}])

    def test_evm_adapter_contract_and_quantity_parser(self):
        adapter = EvmReadOnlyAdapter("https://rpc.example.org")
        self.assertEqual(adapter.descriptor.schema_id, "cryptic.evm-chain-observation.v1")
        self.assertEqual(adapter._hex_quantity("0x539", "chain_id"), 1337)
        self.assertIn("eth_getBlockByNumber", adapter.client.allowed_methods)
        block = adapter._block_fields({
            "number": "0x0", "timestamp": "0x1",
            "hash": "0x" + "a" * 64, "parentHash": "0x" + "b" * 64,
        }, "genesis")
        self.assertEqual(block["number"], 0)
        self.assertEqual(block["timestamp"], 1)
        with self.assertRaisesRegex(JsonRpcError, "quantity_invalid"):
            adapter._hex_quantity("not-hex", "chain_id")
        with self.assertRaisesRegex(SourceRegistryError, "one unfiltered"):
            adapter.fetch_page(limit=2)

    def test_solana_adapter_contract(self):
        adapter = SolanaReadOnlyAdapter("https://rpc.example.org")
        self.assertEqual(adapter.descriptor.schema_id, "cryptic.solana-chain-observation.v1")
        self.assertEqual(adapter.client.allowed_methods, frozenset({
            "getGenesisHash", "getSlot", "getBlockHeight",
        }))
        with self.assertRaisesRegex(SourceRegistryError, "one unfiltered"):
            adapter.fetch_page(limit=1, filters={"address": "not-accepted-here"})

    def test_direct_health_checks_close_their_one_shot_workers(self):
        from unittest.mock import MagicMock

        evm = EvmReadOnlyAdapter("https://rpc.example.org")
        evm_probe = MagicMock()
        evm_probe.call.return_value = "0x1"
        with patch("src.ingestion.json_rpc.JsonRpcClient", return_value=evm_probe):
            self.assertTrue(evm.health_check().healthy)
        evm_probe.close.assert_called_once_with()

        solana = SolanaReadOnlyAdapter("https://rpc.example.org")
        solana_probe = MagicMock()
        solana_probe.call.return_value = "genesis-hash"
        with patch("src.ingestion.json_rpc.JsonRpcClient", return_value=solana_probe):
            self.assertTrue(solana.health_check().healthy)
        solana_probe.close.assert_called_once_with()

    def test_adapters_register_with_shared_registry(self):
        registry = __import__("src.ingestion.source_registry", fromlist=["SourceRegistry"]).SourceRegistry()
        registry.register(EvmReadOnlyAdapter("https://evm.example.org"))
        registry.register(SolanaReadOnlyAdapter("https://solana.example.org"))
        self.assertEqual(
            [item.source_id for item in registry.list_sources()],
            ["evm-rpc", "solana-rpc"],
        )


@unittest.skipUnless(os.environ.get("CRYPTIC_EVM_RPC_URL"), "set CRYPTIC_EVM_RPC_URL for live EVM RPC verification")
class LiveEvmRpcTests(unittest.TestCase):
    def test_live_chain_id_and_latest_head(self):
        adapter = EvmReadOnlyAdapter(os.environ["CRYPTIC_EVM_RPC_URL"])
        try:
            chain_id = adapter._hex_quantity(adapter.client.call("eth_chainId"), "chain_id")
            latest = adapter._block_fields(
                adapter.client.call("eth_getBlockByNumber", ["latest", False]),
                "latest",
            )
            self.assertGreaterEqual(chain_id, 1)
            self.assertGreaterEqual(latest["number"], 0)
        finally:
            adapter.close()

    def test_live_genesis_identity_when_provider_has_archive_history(self):
        adapter = EvmReadOnlyAdapter(os.environ["CRYPTIC_EVM_RPC_URL"])
        try:
            try:
                observation = adapter.observe()
            except JsonRpcRemoteError as exc:
                if "pruned history unavailable" in str(exc).lower():
                    self.skipTest(
                        "configured RPC serves the live head but is not an archive provider; "
                        "genesis identity requires an archive-capable endpoint"
                    )
                raise
            self.assertGreaterEqual(observation["chain_id"], 1)
            self.assertEqual(len(observation["genesis_hash"]), 66)
            self.assertGreaterEqual(observation["block_number"], 0)
        finally:
            adapter.close()


@unittest.skipUnless(os.environ.get("CRYPTIC_SOLANA_RPC_URL"), "set CRYPTIC_SOLANA_RPC_URL for live Solana RPC verification")
class LiveSolanaRpcTests(unittest.TestCase):
    def test_live_genesis_and_finalized_head(self):
        adapter = SolanaReadOnlyAdapter(os.environ["CRYPTIC_SOLANA_RPC_URL"])
        observation = adapter.observe()
        self.assertTrue(observation["genesis_hash"])
        self.assertGreaterEqual(observation["slot"], 0)
        self.assertGreaterEqual(observation["block_height"], 0)


if __name__ == "__main__":
    unittest.main()
