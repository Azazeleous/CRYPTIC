"""mTLS LAN gateway for explicitly registered vendor USB SHA-256d adapters.

This module contains no generic or simulated ASIC driver. A supported device
requires a reviewed adapter implementing UsbSha256dAdapter.
"""
from __future__ import annotations
import hashlib
import ipaddress
import json
import secrets
import sqlite3
import ssl
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Mapping, Protocol
from urllib.parse import urlparse

JOB_SCHEMA = "cryptic.usb-sha256d-job.v1"
RECEIPT_SCHEMA = "cryptic.usb-sha256d-receipt.v1"
DOMAIN = b"CRYPTIC-USB-SHA256D-LEDGER/1\0"
ZERO_HASH = "0" * 64
MAX_U32 = (1 << 32) - 1
MAX_U256 = (1 << 256) - 1
MAX_BODY = 65536

class GatewayError(ValueError):
    """A job, device result, or gateway configuration failed closed."""

class UsbSha256dAdapter(Protocol):
    adapter_id: str
    def device_inventory(self) -> list[Mapping[str, Any]]: ...
    def mine(self, job: Mapping[str, Any]) -> Mapping[str, Any]: ...

def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()

def bitcoin_header(prefix_hex: str, nonce: int) -> bytes:
    if not isinstance(prefix_hex, str) or len(prefix_hex) != 152:
        raise GatewayError("header_prefix_must_be_76_bytes")
    try:
        prefix = bytes.fromhex(prefix_hex)
    except ValueError as exc:
        raise GatewayError("header_prefix_hex_invalid") from exc
    if len(prefix) != 76:
        raise GatewayError("header_prefix_must_be_76_bytes")
    if isinstance(nonce, bool) or not isinstance(nonce, int) or not 0 <= nonce <= MAX_U32:
        raise GatewayError("nonce_out_of_uint32_range")
    return prefix + nonce.to_bytes(4, "little")

def bitcoin_sha256d(header: bytes) -> tuple[str, int]:
    if not isinstance(header, bytes) or len(header) != 80:
        raise GatewayError("bitcoin_header_must_be_exactly_80_bytes")
    digest = hashlib.sha256(hashlib.sha256(header).digest()).digest()
    return digest[::-1].hex(), int.from_bytes(digest, "little")

def _target(value: Any, name: str) -> int:
    if not isinstance(value, str) or len(value) != 64:
        raise GatewayError(name + "_must_be_32_byte_hex")
    try:
        number = int(value, 16)
    except ValueError as exc:
        raise GatewayError(name + "_hex_invalid") from exc
    if not 0 < number <= MAX_U256:
        raise GatewayError(name + "_out_of_range")
    return number

def validate_job(job: Mapping[str, Any], now: int | None = None) -> dict[str, Any]:
    fields = {"schema","job_id","network_id","adapter_id","header_prefix_hex","share_target_hex","network_target_hex","nonce_start","nonce_end_exclusive","expires_at"}
    if not isinstance(job, Mapping) or set(job) != fields:
        raise GatewayError("job_fields_mismatch")
    if job["schema"] != JOB_SCHEMA:
        raise GatewayError("job_schema_unsupported")
    for key in ("job_id","network_id","adapter_id"):
        if not isinstance(job[key], str) or not job[key] or len(job[key].encode()) > 256:
            raise GatewayError(key + "_invalid")
    start, end = job["nonce_start"], job["nonce_end_exclusive"]
    if any(isinstance(x, bool) or not isinstance(x, int) for x in (start,end)) or not 0 <= start < end <= (1 << 32):
        raise GatewayError("nonce_range_invalid")
    expiry = job["expires_at"]
    if isinstance(expiry, bool) or not isinstance(expiry, int) or expiry <= (int(time.time()) if now is None else now):
        raise GatewayError("job_expired_or_expiry_invalid")
    share = _target(job["share_target_hex"], "share_target")
    network = _target(job["network_target_hex"], "network_target")
    if network > share:
        raise GatewayError("network_target_must_be_at_least_as_difficult_as_share_target")
    bitcoin_header(job["header_prefix_hex"], start)
    return dict(job)

class ReceiptLedger:
    """Single-host SQLite WAL/FULL receipt chain; not WORM or external notarization."""
    def __init__(self, path: str | Path):
        p = Path(path).expanduser()
        if p.exists() and p.is_symlink():
            raise GatewayError("ledger_symlink_forbidden")
        p.parent.mkdir(parents=True, exist_ok=True)
        self.path = str(p)
        with self._db() as db:
            db.execute("CREATE TABLE IF NOT EXISTS receipts(seq INTEGER PRIMARY KEY AUTOINCREMENT, prev TEXT NOT NULL, body BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)")
        if not self.verify():
            raise GatewayError("receipt_ledger_integrity_failed")
    def _db(self):
        db = sqlite3.connect(self.path, timeout=15, isolation_level=None)
        db.execute("PRAGMA busy_timeout=15000")
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db
    def append(self, event: Mapping[str, Any]) -> dict[str, Any]:
        body = canonical(dict(event))
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT seq,digest FROM receipts ORDER BY seq DESC LIMIT 1").fetchone()
            prev = row[1] if row else ZERO_HASH
            digest = hashlib.sha256(DOMAIN + bytes.fromhex(prev) + body).hexdigest()
            cur = db.execute("INSERT INTO receipts(prev,body,digest) VALUES(?,?,?)", (prev,body,digest))
            seq = int(cur.lastrowid)
            db.execute("COMMIT")
            return {"sequence":seq,"previous_hash":prev,"event_hash":digest}
    def verify(self) -> bool:
        prev, expected_seq = ZERO_HASH, 1
        with self._db() as db:
            rows = db.execute("SELECT seq,prev,body,digest FROM receipts ORDER BY seq").fetchall()
        for seq, recorded_prev, body, recorded in rows:
            if seq != expected_seq or recorded_prev != prev:
                return False
            expected = hashlib.sha256(DOMAIN + bytes.fromhex(prev) + bytes(body)).hexdigest()
            if not secrets.compare_digest(expected, recorded):
                return False
            prev, expected_seq = recorded, expected_seq + 1
        return True
    def find_job(self, job_id: str):
        with self._db() as db:
            rows = db.execute("SELECT seq,prev,body,digest FROM receipts ORDER BY seq DESC").fetchall()
        for seq, previous, body, digest in rows:
            event = json.loads(bytes(body))
            if event.get("job_id") == job_id:
                event["persistence"] = {"sequence":seq,"previous_hash":previous,"event_hash":digest}
                return event
        return None

class UsbSha256dController:
    def __init__(self, adapters: Mapping[str, UsbSha256dAdapter], ledger: ReceiptLedger):
        if not adapters:
            raise GatewayError("no_vendor_usb_adapters_registered")
        self.adapters, self.ledger = dict(adapters), ledger
        for name, adapter in self.adapters.items():
            if name != getattr(adapter, "adapter_id", None):
                raise GatewayError("adapter_registry_identity_mismatch")
    def inventory(self):
        return [{"adapter_id": name, **dict(item)}
                for name, adapter in sorted(self.adapters.items())
                for item in adapter.device_inventory()]
    def execute(self, raw_job: Mapping[str, Any]) -> dict[str, Any]:
        job = validate_job(raw_job)
        prior = self.ledger.find_job(job["job_id"])
        if prior is not None:
            return prior
        adapter = self.adapters.get(job["adapter_id"])
        if adapter is None:
            raise GatewayError("requested_adapter_not_registered")
        started = int(time.time())
        result = dict(adapter.mine(job))
        finished = int(time.time())
        nonce, attempts = result.get("nonce"), result.get("attempts")
        if isinstance(nonce, bool) or not isinstance(nonce, int) or not job["nonce_start"] <= nonce < job["nonce_end_exclusive"]:
            raise GatewayError("driver_nonce_invalid_or_outside_assigned_range")
        if isinstance(attempts, bool) or not isinstance(attempts, int) or not 1 <= attempts <= job["nonce_end_exclusive"] - job["nonce_start"]:
            raise GatewayError("driver_attempt_count_invalid")
        header = bitcoin_header(job["header_prefix_hex"], nonce)
        block_hash, pow_value = bitcoin_sha256d(header)
        share, network = int(job["share_target_hex"],16), int(job["network_target_hex"],16)
        share_met, network_met = pow_value <= share, pow_value <= network
        status = "NETWORK_TARGET_CANDIDATE" if network_met else "WORK_VERIFIED" if share_met else "WORK_REJECTED"
        safe = {k:result[k] for k in ("device_serial","firmware_version","started_at","finished_at","telemetry_sha256","attestation_reference") if k in result}
        receipt = {
            "schema":RECEIPT_SCHEMA,"receipt_id":str(uuid.uuid4()),"job_id":job["job_id"],
            "network_id":job["network_id"],"adapter_id":job["adapter_id"],
            "nonce_start":job["nonce_start"],"nonce_end_exclusive":job["nonce_end_exclusive"],"header_hex":header.hex(),
            "nonce":nonce,"block_hash_display_order":block_hash,"pow_value_hex":f"{pow_value:064x}",
            "share_target_hex":job["share_target_hex"],"network_target_hex":job["network_target_hex"],
            "status":status,"attempts_reported_by_driver":attempts,"gateway_started_at":started,
            "gateway_finished_at":finished,"driver_evidence":safe,
            "verification":{"method":"independent_bitcoin_header_sha256d","header_bytes":80,
                "nonce_encoding":"uint32_little_endian","pow_integer_encoding":"little_endian_digest",
                "share_target_met":share_met,"network_target_met":network_met},
            "pool_submission":"NOT_ATTEMPTED","network_acceptance":"NOT_ESTABLISHED",
            "chain_confirmation":"NOT_ESTABLISHED"}
        receipt["persistence"] = self.ledger.append(receipt)
        return receipt

def make_mtls_server(controller: UsbSha256dController, bind_host: str, bind_port: int,
                     server_cert: str, server_key: str, client_ca: str,
                     authorized_clients: Mapping[str, tuple[str,...]]) -> ThreadingHTTPServer:
    try:
        address = ipaddress.ip_address(bind_host)
    except ValueError as exc:
        raise GatewayError("bind_host_must_be_literal_private_ip") from exc
    if not (address.is_private or address.is_loopback) or address.is_unspecified or address.is_multicast:
        raise GatewayError("bind_host_must_be_private_or_loopback")
    if not 1 <= bind_port <= 65535:
        raise GatewayError("bind_port_invalid")
    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version = "CRYPTIC-USB-SHA256D/1", ""
        def identity(self):
            for rdn in self.connection.getpeercert().get("subject", ()):
                for key, value in rdn:
                    if key == "commonName":
                        return value
            return None
        def send_json(self, status, value):
            body = canonical(dict(value))
            self.send_response(status)
            self.send_header("Content-Type","application/json")
            self.send_header("Content-Length",str(len(body)))
            self.send_header("Cache-Control","no-store")
            self.send_header("X-Content-Type-Options","nosniff")
            self.end_headers()
            self.wfile.write(body)
        def do_GET(self):
            identity = self.identity()
            if identity not in authorized_clients:
                self.send_json(403,{"error":"client_not_authorized"}); return
            route = urlparse(self.path).path
            if route == "/v1/health":
                self.send_json(200,{"service":"CRYPTIC-USB-SHA256D","status":"ready","ledger_integrity":controller.ledger.verify()})
            elif route == "/v1/devices":
                self.send_json(200,{"devices":controller.inventory()})
            else:
                self.send_json(404,{"error":"not_found"})
        def do_POST(self):
            identity = self.identity()
            if identity not in authorized_clients:
                self.send_json(403,{"error":"client_not_authorized"}); return
            if urlparse(self.path).path != "/v1/jobs":
                self.send_json(404,{"error":"not_found"}); return
            try:
                length = int(self.headers.get("Content-Length","0"))
            except ValueError:
                self.send_json(400,{"error":"content_length_invalid"}); return
            if not 1 <= length <= MAX_BODY:
                self.send_json(413,{"error":"body_size_invalid"}); return
            try:
                job = validate_job(json.loads(self.rfile.read(length)))
                if job["adapter_id"] not in authorized_clients[identity]:
                    raise GatewayError("client_adapter_scope_denied")
                self.send_json(200,controller.execute(job))
            except (GatewayError,json.JSONDecodeError,UnicodeDecodeError) as exc:
                self.send_json(400,{"error":str(exc)[:160]})
        def log_message(self, _format, *_args):
            return
    server = ThreadingHTTPServer((bind_host,bind_port),Handler)
    tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.verify_mode = ssl.CERT_REQUIRED
    tls.load_cert_chain(server_cert,server_key)
    tls.load_verify_locations(cafile=client_ca)
    server.socket = tls.wrap_socket(server.socket,server_side=True)
    return server
