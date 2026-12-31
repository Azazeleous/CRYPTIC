import json
import unittest
from urllib.parse import urlsplit, parse_qs

from adapters.viabtc_readonly import ViaBTCAPIError, ViaBTCClient


class FakeResponse:
    def __init__(self, payload):
        self._body = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return self._body


class FakeTransport:
    def __init__(self, payloads):
        self.payloads = payloads
        self.requests = []

    def __call__(self, request, timeout):
        self.requests.append((request, timeout))
        parsed = urlsplit(request.full_url)
        page = int(parse_qs(parsed.query).get("page", ["1"])[0])
        payload = self.payloads.get((parsed.path, page), self.payloads.get(parsed.path))
        if payload is None:
            raise AssertionError("unexpected endpoint: " + parsed.path)
        return FakeResponse(payload)


class ViaBTCReadOnlyTests(unittest.TestCase):
    def client(self, payloads):
        transport = FakeTransport(payloads)
        return ViaBTCClient("unit-test-key", opener=transport), transport

    def test_account_scrubs_observer_credentials_and_personal_fields(self):
        client, transport = self.client({
            "/res/openapi/v1/account": {
                "code": 0,
                "data": {
                    "account": {
                        "id": 7, "account": "test", "email": "private@example.invalid",
                        "mobile": "000", "create_time": 123,
                    },
                    "observer": [{"access_key": "must-not-leak"}],
                    "withdraw_address": [{"coin": "BTC", "address": "bc1qexample"}],
                    "balance": [{"coin": "BTC", "amount": "0.1"}],
                },
                "message": "OK",
            }
        })
        result = client.account()
        self.assertEqual(result["account"]["account"], "test")
        self.assertNotIn("email", result["account"])
        self.assertNotIn("observer", result)
        self.assertNotIn("must-not-leak", json.dumps(result))
        request, _ = transport.requests[0]
        self.assertEqual(request.get_header("X-api-key"), "unit-test-key")
        self.assertIsNone(request.get_header("X-signature"))

    def test_worker_pagination_follows_has_next(self):
        client, transport = self.client({
            ("/res/openapi/v1/hashrate/worker", 1): {
                "code": 0, "data": {
                    "count": 2, "data": [{"worker_name": "asic01"}],
                    "has_next": True, "total_page": 2,
                }, "message": "OK",
            },
            ("/res/openapi/v1/hashrate/worker", 2): {
                "code": 0, "data": {
                    "count": 2, "data": [{"worker_name": "asic02"}],
                    "has_next": False, "total_page": 2,
                }, "message": "OK",
            },
        })
        rows = client.workers()
        self.assertEqual([row["worker_name"] for row in rows], ["asic01", "asic02"])
        self.assertEqual(len(transport.requests), 2)

    def test_payment_history_root_array_envelope(self):
        client, _ = self.client({
            "/res/openapi/v1/wallet/payment/history": {
                "code": 0, "count": 1, "curr_page": 1,
                "data": [{"coin": "BTC", "amount": "0.001", "address": "bc1q", "tx": "abc"}],
                "has_next": False, "total_page": 1, "message": "OK",
            }
        })
        self.assertEqual(client.payment_history()[0]["tx"], "abc")

    def test_payout_destination_comparison_is_non_mutating(self):
        account = {"withdraw_addresses": [{"coin": "BTC", "address": "bc1qexpected"}]}
        self.assertEqual(
            ViaBTCClient.compare_payout_destination(account, "bc1qexpected")["status"],
            "MATCH",
        )
        self.assertEqual(
            ViaBTCClient.compare_payout_destination(account, "bc1qother")["status"],
            "MISMATCH",
        )
        missing = ViaBTCClient.compare_payout_destination(account, None)
        self.assertEqual(missing["status"], "NOT_CONFIGURED")
        self.assertFalse(missing["mutation_performed"])

    def test_nonzero_api_code_fails_closed(self):
        client, _ = self.client({
            "/res/openapi/v1/hashrate": {"code": 1001, "message": "denied"}
        })
        with self.assertRaises(ViaBTCAPIError):
            client.hashrate()

    def test_requires_https_and_api_key(self):
        with self.assertRaises(ValueError):
            ViaBTCClient("")
        with self.assertRaises(ValueError):
            ViaBTCClient("key", base_url="http://example.invalid")

    def test_snapshot_keeps_external_payment_verification_unverified(self):
        client, _ = self.client({
            "/res/openapi/v1/account": {
                "code": 0, "data": {
                    "account": {"id": 7, "account": "test"},
                    "withdraw_address": [], "balance": [],
                },
            },
            "/res/openapi/v1/hashrate": {"code": 0, "data": {"coin": "BTC"}},
            ("/res/openapi/v1/hashrate/worker", 1): {
                "code": 0, "data": {"data": [], "has_next": False, "total_page": 1},
            },
            "/res/openapi/v1/profit": {"code": 0, "data": {"coin": "BTC"}},
            "/res/openapi/v1/profit/history": {
                "code": 0, "data": {"data": [], "has_next": False, "total_page": 1},
            },
            "/res/openapi/v1/wallet/payment/history": {
                "code": 0, "data": [], "has_next": False, "total_page": 1,
            },
        })
        result = client.snapshot()
        self.assertEqual(result["payment_verification"]["blockchain_confirmation"], "NOT_CHECKED")
        self.assertEqual(result["payment_verification"]["coinbase_credit"], "NOT_CONNECTED")


if __name__ == "__main__":
    unittest.main()
