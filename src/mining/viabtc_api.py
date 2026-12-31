"""ViaBTC account API client used by CRYPTIC's pool adapter.

The API key authenticates HTTP account/telemetry requests. It is not a
Stratum credential; Stratum still authorizes shares with account.worker.
Only documented read-only endpoints are implemented here.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


DEFAULT_API_BASE = "https://www.viabtc.net"


class ViaBTCAPIError(RuntimeError):
    """A sanitized ViaBTC API transport or response error."""


class ViaBTCAPIClient:
    def __init__(
        self,
        api_key: str,
        *,
        base_url: str = DEFAULT_API_BASE,
        timeout: float = 10.0,
    ) -> None:
        if not api_key or not api_key.strip():
            raise ValueError("VIABTC_API_KEY is required")
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        self._api_key = api_key.strip()
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _get(self, path: str, params: dict[str, str] | None = None) -> dict[str, Any]:
        query = urllib.parse.urlencode(params or {})
        url = self.base_url + path + (("?" + query) if query else "")
        request = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json",
                "User-Agent": "CRYPTIC-ViaBTC-Adapter/1.0",
                "X-API-KEY": self._api_key,
            },
            method="GET",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise ViaBTCAPIError(f"ViaBTC HTTP status {exc.code}") from None
        except urllib.error.URLError as exc:
            raise ViaBTCAPIError(f"ViaBTC API transport failed: {exc.reason}") from None
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ViaBTCAPIError("ViaBTC returned invalid JSON") from None
        if not isinstance(payload, dict):
            raise ViaBTCAPIError("ViaBTC response was not an object")
        if payload.get("code") != 0:
            # Never include request headers or credentials in diagnostics.
            raise ViaBTCAPIError(
                f"ViaBTC API rejected request (code={payload.get('code')!r})"
            )
        data = payload.get("data")
        if not isinstance(data, dict):
            raise ViaBTCAPIError("ViaBTC response omitted data")
        return data

    def get_account(self) -> dict[str, Any]:
        """Read the authenticated account identity and account metadata."""
        return self._get("/res/openapi/v1/account")

    def get_hashrate(self, coin: str = "BTC") -> dict[str, Any]:
        """Read account hashrate and worker counts for a supported coin."""
        return self._get("/res/openapi/v1/hashrate", {"coin": coin.upper()})
