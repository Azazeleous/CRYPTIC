"""CRYPTIC local USB ASIC service and authenticated Cloudflare mesh agent.

The service only loads explicitly selected, installed vendor drivers. It never
sends generic commands to unknown USB devices. Use mode=both to expose the
mTLS LAN API and poll the configured Cryptic mesh worker from one USB host.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import hmac
import importlib.metadata
import json
import os
import secrets
import signal
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Mapping
from urllib.parse import urljoin

from .usb_sha256d_gateway import ReceiptLedger, UsbSha256dController, make_mtls_server

class MeshProtocolError(RuntimeError):
    pass

def _json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")

def _b64u(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")

def _unb64u(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise MeshProtocolError("redirect_refused")

class CrypticMeshAgent:
    def __init__(self, *, base_url: str, agent_id: str, secret: str,
                 controller: UsbSha256dController, timeout: float = 20.0):
        if not base_url.startswith("https://"):
            raise MeshProtocolError("mesh_url_must_use_https")
        if not agent_id or len(agent_id) > 128:
            raise MeshProtocolError("agent_id_invalid")
        if len(secret.encode("utf-8")) < 32:
            raise MeshProtocolError("agent_hmac_secret_must_be_at_least_32_bytes")
        self.base_url = base_url.rstrip("/") + "/"
        self.agent_id = agent_id
        self.secret = secret.encode("utf-8")
        self.controller = controller
        self.timeout = timeout
        self.opener = urllib.request.build_opener(_NoRedirect())

    def _post(self, path: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        body = _json(dict(payload))
        timestamp = str(int(time.time()))
        nonce = secrets.token_urlsafe(24).rstrip("=")
        signed = timestamp.encode() + b"." + nonce.encode() + b"." + body
        signature = _b64u(hmac.new(self.secret, signed, hashlib.sha256).digest())
        request = urllib.request.Request(
            urljoin(self.base_url, path.lstrip("/")),
            data=body,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "X-Cryptic-Agent-Time": timestamp,
                "X-Cryptic-Agent-Nonce": nonce,
                "X-Cryptic-Agent-Signature": signature,
            },
            method="POST",
        )
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                raw = response.read(200_000)
        except urllib.error.HTTPError as exc:
            raise MeshProtocolError("mesh_http_" + str(exc.code)) from None
        except urllib.error.URLError as exc:
            raise MeshProtocolError("mesh_transport_failed") from None
        try:
            result = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise MeshProtocolError("mesh_response_invalid_json") from None
        if not isinstance(result, dict):
            raise MeshProtocolError("mesh_response_not_object")
        return result

    def _verify_envelope(self, envelope: Mapping[str, Any]) -> None:
        if envelope.get("version") != "cryptic-mesh/1":
            raise MeshProtocolError("mesh_envelope_version_invalid")
        if envelope.get("destination") != self.agent_id:
            raise MeshProtocolError("mesh_envelope_destination_mismatch")
        if envelope.get("expires_at", 0) <= int(time.time()):
            raise MeshProtocolError("mesh_envelope_expired")
        if envelope.get("issued_at", int(time.time()) + 1) > int(time.time()) + 5:
            raise MeshProtocolError("mesh_envelope_issued_in_future")
        signature = envelope.get("edge_signature")
        if not isinstance(signature, str):
            raise MeshProtocolError("mesh_envelope_signature_missing")
        unsigned = dict(envelope)
        unsigned.pop("edge_signature", None)
        expected = hmac.new(self.secret, _json(unsigned), hashlib.sha256).digest()
        try:
            supplied = _unb64u(signature)
        except Exception:
            raise MeshProtocolError("mesh_envelope_signature_invalid") from None
        if not hmac.compare_digest(expected, supplied):
            raise MeshProtocolError("mesh_envelope_signature_invalid")
        payload = envelope.get("payload")
        if not isinstance(payload, dict):
            raise MeshProtocolError("mesh_envelope_payload_invalid")
        payload_hash = _b64u(hashlib.sha256(_json(payload)).digest())
        if not hmac.compare_digest(payload_hash, str(envelope.get("payload_sha256", ""))):
            raise MeshProtocolError("mesh_envelope_payload_hash_invalid")

    def poll_once(self) -> dict[str, Any]:
        response = self._post("/v1/mesh/agent/poll", {"agent_id": self.agent_id})
        envelope = response.get("job")
        if envelope is None:
            return {"status": "idle"}
        if not isinstance(envelope, dict):
            raise MeshProtocolError("mesh_job_envelope_invalid")
        self._verify_envelope(envelope)
        payload = envelope["payload"]
        if payload.get("action") != "cryptic.mining.job":
            raise MeshProtocolError("mesh_action_not_supported")
        arguments = payload.get("arguments")
        if not isinstance(arguments, dict) or not isinstance(arguments.get("job"), dict):
            raise MeshProtocolError("mining_job_missing")
        try:
            receipt = self.controller.execute(arguments["job"])
            result = self._post("/v1/mesh/agent/result", {
                "message_id": envelope["message_id"],
                "status": "completed",
                "result": receipt,
            })
            if result.get("stored") is not True:
                raise MeshProtocolError("mesh_result_not_stored")
            return {"status": "completed", "receipt_id": receipt.get("receipt_id"),
                    "job_id": receipt.get("job_id")}
        except Exception as exc:
            # The local receipt ledger is authoritative if the result post fails.
            try:
                self._post("/v1/mesh/agent/result", {
                    "message_id": envelope.get("message_id", ""),
                    "status": "failed",
                    "result": {"error_type": type(exc).__name__},
                })
            except Exception:
                pass
            raise

def _load_controller() -> UsbSha256dController:
    selected = {x.strip() for x in os.environ.get("CRYPTIC_USB_DRIVER_IDS", "").split(",") if x.strip()}
    if not selected:
        raise MeshProtocolError("CRYPTIC_USB_DRIVER_IDS_not_configured")
    adapters = {}
    for ep in importlib.metadata.entry_points(group="cryptic.usb_sha256d_drivers"):
        if ep.name not in selected:
            continue
        factory = ep.load()
        adapter = factory() if callable(factory) else factory
        if getattr(adapter, "adapter_id", None) != ep.name:
            raise MeshProtocolError("installed_driver_identity_mismatch")
        adapters[ep.name] = adapter
    missing = selected - set(adapters)
    if missing:
        raise MeshProtocolError("selected_usb_driver_not_installed")
    ledger_path = os.environ.get("CRYPTIC_USB_LEDGER", str(os.path.expanduser("~/Æ/logs/usb-sha256d-receipts.sqlite3")))
    return UsbSha256dController(adapters, ReceiptLedger(ledger_path))

def _serve(controller: UsbSha256dController):
    import json as _json_module
    raw = os.environ.get("CRYPTIC_USB_CLIENTS_JSON", "{}")
    clients = _json_module.loads(raw)
    if not isinstance(clients, dict) or not clients:
        raise MeshProtocolError("CRYPTIC_USB_CLIENTS_JSON_requires_client_certificate_allowlist")
    authorized = {str(k): tuple(str(x) for x in v) for k, v in clients.items() if isinstance(v, list)}
    server = make_mtls_server(
        controller=controller,
        bind_host=os.environ["CRYPTIC_USB_BIND_HOST"],
        bind_port=int(os.environ.get("CRYPTIC_USB_BIND_PORT", "9443")),
        server_cert=os.environ["CRYPTIC_USB_SERVER_CERT"],
        server_key=os.environ["CRYPTIC_USB_SERVER_KEY"],
        client_ca=os.environ["CRYPTIC_USB_CLIENT_CA"],
        authorized_clients=authorized,
    )
    server.serve_forever()

def main():
    parser = argparse.ArgumentParser(description="CRYPTIC USB SHA256d LAN and mesh service")
    parser.add_argument("--mode", choices=("server","mesh-agent","both"), default="both")
    parser.add_argument("--interval", type=float, default=5.0)
    parser.add_argument("--once", action="store_true", help="poll the mesh exactly once")
    args = parser.parse_args()
    controller = _load_controller()
    if args.mode in ("server","both"):
        thread = threading.Thread(target=_serve, args=(controller,), daemon=True)
        thread.start()
    if args.mode == "server":
        while True:
            time.sleep(3600)
    base = os.environ.get("CRYPTIC_MESH_BASE_URL", "https://cryptic-sos-mesh.saytyarnornglorei.workers.dev")
    agent = CrypticMeshAgent(
        base_url=base,
        agent_id=os.environ["CRYPTIC_MESH_AGENT_ID"],
        secret=os.environ["CRYPTIC_MESH_AGENT_HMAC_SECRET"],
        controller=controller,
    )
    if args.once:
        print(json.dumps(agent.poll_once(), sort_keys=True))
        return
    interval = max(1.0, min(args.interval, 300.0))
    while True:
        try:
            result = agent.poll_once()
            print(json.dumps(result, sort_keys=True))
        except Exception as exc:
            print(json.dumps({"status":"error","error_type":type(exc).__name__},sort_keys=True))
        time.sleep(interval)

if __name__ == "__main__":
    main()
