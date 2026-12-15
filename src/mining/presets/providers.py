from __future__ import annotations
import json
import os
import socket
import ssl
import threading
from dataclasses import dataclass
from typing import Any

class PoolTransportError(ConnectionError):
    pass

@dataclass(frozen=True)
class PoolEndpoint:
    provider_id: str
    protocol: str
    host: str
    port: int
    username_env: str
    password_env: str
    tls: bool = True
    timeout_seconds: float = 15.0

    def validate(self) -> None:
        if self.protocol != "stratum-v1":
            raise PoolTransportError("protocol_runtime_not_available")
        if not self.provider_id or not self.host or not 1 <= self.port <= 65535:
            raise PoolTransportError("pool_endpoint_invalid")
        if not self.tls:
            raise PoolTransportError("plaintext_pool_transport_disabled")
        if not 1 <= self.timeout_seconds <= 120:
            raise PoolTransportError("pool_timeout_out_of_bounds")

class StratumV1Client:
    def __init__(self, endpoint: PoolEndpoint, *, ssl_context: ssl.SSLContext | None = None):
        endpoint.validate()
        self.endpoint = endpoint
        self.ssl_context = ssl_context or ssl.create_default_context()
        self._socket: socket.socket | ssl.SSLSocket | None = None
        self._reader: Any = None
        self._write_lock = threading.Lock()
        self._request_id = 0

    def connect(self) -> None:
        if self._socket is not None:
            raise PoolTransportError("already_connected")
        raw = socket.create_connection((self.endpoint.host, self.endpoint.port), self.endpoint.timeout_seconds)
        try:
            wrapped = self.ssl_context.wrap_socket(raw, server_hostname=self.endpoint.host)
            wrapped.settimeout(self.endpoint.timeout_seconds)
            self._socket = wrapped
            self._reader = wrapped.makefile("rb")
        except Exception:
            raw.close()
            raise

    def close(self) -> None:
        reader, sock = self._reader, self._socket
        self._reader = None
        self._socket = None
        if reader is not None:
            reader.close()
        if sock is not None:
            sock.close()

    def request(self, method: str, params: list[Any]) -> dict[str, Any]:
        if self._socket is None or not method:
            raise PoolTransportError("pool_not_connected_or_method_invalid")
        with self._write_lock:
            self._request_id += 1
            request_id = self._request_id
            payload = json.dumps({"id": request_id, "method": method, "params": params}, separators=(",", ":"), allow_nan=False).encode("utf-8") + b"\n"
            try:
                self._socket.sendall(payload)
                while True:
                    line = self._reader.readline(1_048_577)
                    if not line or len(line) > 1_048_576:
                        raise PoolTransportError("pool_response_invalid")
                    message = json.loads(line.decode("utf-8"))
                    if isinstance(message, dict) and message.get("id") == request_id:
                        return message
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise PoolTransportError("pool_request_failed") from exc

    def subscribe(self, agent: str = "CRYPTIC/1") -> dict[str, Any]:
        return self.request("mining.subscribe", [agent])

    def authorize(self) -> dict[str, Any]:
        username = os.environ.get(self.endpoint.username_env)
        password = os.environ.get(self.endpoint.password_env)
        if not username or password is None:
            raise PoolTransportError("pool_credentials_missing")
        return self.request("mining.authorize", [username, password])

    def submit(self, worker: str, job_id: str, extranonce2: str, ntime: str, nonce: str) -> dict[str, Any]:
        return self.request("mining.submit", [worker, job_id, extranonce2, ntime, nonce])

    def __enter__(self) -> "StratumV1Client":
        self.connect()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
