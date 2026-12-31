"""Read-only ViaBTC Pool API adapter for CRYPTIC.

Observes pool/account data only. No Stratum work, share submission, payout
mutation, transaction signing, or credential persistence is performed.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Mapping

DEFAULT_BASE_URL = "https://www.viabtc.net"
SCHEMA = "CRYPTIC-VIABTC-SNAPSHOT/1"


class ViaBTCError(RuntimeError):
    pass


class ViaBTCAPIError(ViaBTCError):
    pass


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _rows_and_page(data: Any, payload: Mapping[str, Any]) -> tuple[list, bool, int]:
    envelope = data if isinstance(data, dict) else payload
    rows = envelope.get("data", []) if isinstance(envelope, dict) else data
    if not isinstance(rows, list):
        rows = []
    has_next = bool(envelope.get("has_next", False)) if isinstance(envelope, dict) else False
    try:
        total_pages = max(1, int(envelope.get("total_page", 1))) if isinstance(envelope, dict) else 1
    except (TypeError, ValueError):
        total_pages = 1
    return rows, has_next, total_pages


class ViaBTCClient:
    """Stdlib-only client for ViaBTC's documented unsigned read endpoints."""

    def __init__(
        self,
        api_key: str,
        *,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = 15.0,
        opener: Callable[..., Any] | None = None,
    ) -> None:
        if not isinstance(api_key, str) or not api_key.strip():
            raise ValueError("viabtc_api_key_required")
        parsed = urllib.parse.urlsplit(base_url)
        if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
            raise ValueError("base_url_must_be_https")
        if parsed.query or parsed.fragment:
            raise ValueError("base_url_must_not_contain_query_or_fragment")
        if not isinstance(timeout, (int, float)) or timeout <= 0:
            raise ValueError("timeout_must_be_positive")
        self._api_key = api_key.strip()
        self._base_url = base_url.rstrip("/")
        self._timeout = float(timeout)
        self._opener = opener or urllib.request.urlopen

    @classmethod
    def from_env(cls) -> "ViaBTCClient":
        return cls(
            os.environ.get("VIABTC_API_KEY", ""),
            base_url=os.environ.get("VIABTC_API_BASE", DEFAULT_BASE_URL),
            timeout=float(os.environ.get("VIABTC_TIMEOUT", "15")),
        )

    def _get(self, path: str, params: Mapping[str, Any] | None = None) -> dict:
        query = urllib.parse.urlencode(
            sorted((key, value) for key, value in (params or {}).items() if value is not None)
        )
        url = self._base_url + path + (("?" + query) if query else "")
        request = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json",
                "X-API-KEY": self._api_key,
                "User-Agent": "CRYPTIC-ViaBTC-Adapter/1.0",
            },
            method="GET",
        )
        try:
            with self._opener(request, timeout=self._timeout) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            raise ViaBTCAPIError("viabtc_http_error:" + str(exc.code)) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ViaBTCAPIError("viabtc_transport_error:" + type(exc).__name__) from exc
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ViaBTCAPIError("viabtc_invalid_json") from exc
        if not isinstance(payload, dict):
            raise ViaBTCAPIError("viabtc_response_not_object")
        if payload.get("code") != 0:
            code = payload.get("code", "missing")
            message = str(payload.get("message", "unknown"))[:120]
            raise ViaBTCAPIError("viabtc_application_error:" + str(code) + ":" + message)
        return payload

    def account(self) -> dict:
        payload = self._get("/res/openapi/v1/account")
        data = payload.get("data")
        if not isinstance(data, dict):
            raise ViaBTCAPIError("viabtc_account_data_missing")
        account = data.get("account")
        account = account if isinstance(account, dict) else {}
        # Exclude observer access keys, email, phone, and unrelated personal fields.
        return {
            "account": {
                key: account.get(key)
                for key in ("id", "parent_user_id", "account", "create_time")
                if key in account
            },
            "withdraw_addresses": data.get("withdraw_address", [])
            if isinstance(data.get("withdraw_address", []), list) else [],
            "balances": data.get("balance", [])
            if isinstance(data.get("balance", []), list) else [],
        }

    def hashrate(self, coin: str = "BTC") -> dict:
        data = self._get("/res/openapi/v1/hashrate", {"coin": coin.upper()}).get("data")
        if not isinstance(data, dict):
            raise ViaBTCAPIError("viabtc_hashrate_data_missing")
        return data

    def workers(self, coin: str = "BTC", *, limit: int = 50, max_pages: int = 100) -> list[dict]:
        if not 1 <= limit <= 1000 or not 1 <= max_pages <= 1000:
            raise ValueError("pagination_bounds_invalid")
        result: list[dict] = []
        for page in range(1, max_pages + 1):
            payload = self._get(
                "/res/openapi/v1/hashrate/worker",
                {"coin": coin.upper(), "page": page, "limit": limit},
            )
            rows, has_next, total_pages = _rows_and_page(payload.get("data"), payload)
            result.extend(row for row in rows if isinstance(row, dict))
            if not has_next and page >= total_pages:
                return result
            if not has_next and not rows:
                return result
        raise ViaBTCAPIError("viabtc_worker_pagination_limit_reached")

    def profit_summary(self, coin: str = "BTC") -> dict:
        data = self._get("/res/openapi/v1/profit", {"coin": coin.upper()}).get("data")
        if not isinstance(data, dict):
            raise ViaBTCAPIError("viabtc_profit_data_missing")
        return data

    def _history(
        self,
        path: str,
        coin: str,
        *,
        start_date: str | None = None,
        end_date: str | None = None,
        utc: bool | None = None,
        limit: int = 50,
        max_pages: int = 100,
    ) -> list[dict]:
        if not 1 <= limit <= 1000 or not 1 <= max_pages <= 1000:
            raise ValueError("pagination_bounds_invalid")
        result: list[dict] = []
        for page in range(1, max_pages + 1):
            params = {
                "coin": coin.upper(),
                "start_date": start_date,
                "end_date": end_date,
                "utc": "true" if utc is True else "false" if utc is False else None,
                "page": page,
                "limit": limit,
            }
            payload = self._get(path, params)
            rows, has_next, total_pages = _rows_and_page(payload.get("data"), payload)
            result.extend(row for row in rows if isinstance(row, dict))
            if not has_next and page >= total_pages:
                return result
            if not has_next and not rows:
                return result
        raise ViaBTCAPIError("viabtc_history_pagination_limit_reached")

    def profit_history(
        self, coin: str = "BTC", *, start_date: str | None = None,
        end_date: str | None = None, utc: bool | None = None,
    ) -> list[dict]:
        return self._history(
            "/res/openapi/v1/profit/history", coin,
            start_date=start_date, end_date=end_date, utc=utc,
        )

    def payment_history(
        self, coin: str = "BTC", *, start_date: str | None = None,
        end_date: str | None = None, utc: bool | None = None,
    ) -> list[dict]:
        return self._history(
            "/res/openapi/v1/wallet/payment/history", coin,
            start_date=start_date, end_date=end_date, utc=utc,
        )

    @staticmethod
    def compare_payout_destination(account: Mapping[str, Any], expected_address: str | None) -> dict:
        configured = [
            item.get("address")
            for item in account.get("withdraw_addresses", [])
            if isinstance(item, dict) and isinstance(item.get("address"), str)
        ]
        if not expected_address:
            status, matched = "NOT_CONFIGURED", None
        else:
            matched = expected_address in configured
            status = "MATCH" if matched else "MISMATCH"
        return {
            "status": status,
            "expected_address": expected_address,
            "viabtc_withdraw_addresses": configured,
            "match": matched,
            "mutation_performed": False,
        }

    def snapshot(
        self,
        coin: str = "BTC",
        *,
        expected_payout_address: str | None = None,
        start_date: str | None = None,
        end_date: str | None = None,
        utc: bool | None = True,
    ) -> dict:
        account = self.account()
        payments = self.payment_history(
            coin, start_date=start_date, end_date=end_date, utc=utc,
        )
        return {
            "schema": SCHEMA,
            "source": "ViaBTC Pool API",
            "fetched_at": _utc_now(),
            "coin": coin.upper(),
            "account": account,
            "hashrate": self.hashrate(coin),
            "workers": self.workers(coin),
            "profit_summary": self.profit_summary(coin),
            "profit_history": self.profit_history(
                coin, start_date=start_date, end_date=end_date, utc=utc,
            ),
            "payment_history": payments,
            "payout_destination": self.compare_payout_destination(
                account, expected_payout_address,
            ),
            "payment_verification": {
                "pool_records_returned": len(payments),
                "blockchain_confirmation": "NOT_CHECKED",
                "coinbase_credit": "NOT_CONNECTED",
                "note": (
                    "ViaBTC payment history is a pool-side record; it does not "
                    "prove blockchain confirmation or Coinbase account credit."
                ),
            },
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only ViaBTC account and payout monitor")
    parser.add_argument("--coin", default="BTC")
    parser.add_argument("--start-date")
    parser.add_argument("--end-date")
    parser.add_argument(
        "--expected-payout-address",
        default=os.environ.get("CRYPTIC_EXPECTED_BTC_PAYOUT_ADDRESS"),
    )
    parser.add_argument("--compact", action="store_true")
    args = parser.parse_args(argv)
    try:
        snapshot = ViaBTCClient.from_env().snapshot(
            args.coin,
            expected_payout_address=args.expected_payout_address,
            start_date=args.start_date,
            end_date=args.end_date,
            utc=True,
        )
    except (ViaBTCError, ValueError) as exc:
        parser.exit(2, "ERROR: " + str(exc) + "\n")
    print(json.dumps(snapshot, sort_keys=True, indent=None if args.compact else 2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
