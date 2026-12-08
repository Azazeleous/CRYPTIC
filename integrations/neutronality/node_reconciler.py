#!/usr/bin/env python3
"""Local NEXUS alert reconciler. Verifies signed-heartbeat inventory; never executes remote commands."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAX_RESPONSE = 1024 * 1024
HEARTBEAT_TTL = 180

def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

def fetch_json(url: str, token: str) -> dict[str, Any]:
    request = urllib.request.Request(url, headers={"Authorization": "Bearer " + token, "Accept": "application/json"})
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)
    opener = urllib.request.build_opener(NoRedirect)
    with opener.open(request, timeout=10) as response:
        raw = response.read(MAX_RESPONSE + 1)
        if len(raw) > MAX_RESPONSE:
            raise ValueError("mesh response exceeds size limit")
        value = json.loads(raw.decode("utf-8"))
        if not isinstance(value, dict):
            raise ValueError("mesh response must be an object")
        return value

def reconcile_event(event: dict[str, Any], inventory: dict[str, Any], observed_at: str | None = None) -> dict[str, Any]:
    event_type = event.get("event_type")
    payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}
    node_id = payload.get("node_id")
    nodes = inventory.get("nodes") if isinstance(inventory.get("nodes"), list) else []
    node = next((n for n in nodes if isinstance(n, dict) and n.get("node_id") == node_id), None)
    decision = "LOCAL_STATUS_MISMATCH"
    reason = "node_not_found_in_local_inventory"
    if node is not None:
        state = node.get("state")
        metadata = node.get("metadata") if isinstance(node.get("metadata"), dict) else {}
        last_seen = node.get("last_seen")
        fresh = isinstance(last_seen, (int, float)) and 0 <= time.time() - float(last_seen) <= HEARTBEAT_TTL
        if event_type == "mesh.node.software_revision_changed":
            expected = payload.get("current_revision")
            observed = metadata.get("software_revision")
            repository_ok = metadata.get("repository") == payload.get("repository")
            if state == "ONLINE" and fresh and observed == expected and repository_ok:
                decision, reason = "LOCAL_STATUS_CONFIRMED", "fresh_signed_heartbeat_matches_repository_revision"
            else:
                reason = "heartbeat_state_or_revision_does_not_match_alert"
        elif event_type == "mesh.node.state_changed":
            target = payload.get("to")
            if target == "ONLINE" and state == "ONLINE" and fresh:
                decision, reason = "LOCAL_STATUS_CONFIRMED", "fresh_signed_heartbeat_confirms_online_state"
            elif target == "STALE" and state == "STALE" and not fresh:
                decision, reason = "LOCAL_STATUS_CONFIRMED", "heartbeat_ttl_expiry_confirmed_by_local_inventory"
            elif target == "PENDING" and state == "PENDING":
                decision, reason = "LOCAL_STATUS_CONFIRMED", "enrollment_pending_first_heartbeat"
            elif target == "REVOKED" and state == "REVOKED":
                decision, reason = "LOCAL_STATUS_CONFIRMED", "revocation_visible_in_local_inventory"
            else:
                reason = "local_inventory_does_not_confirm_target_state"
        elif event_type == "mesh.node.revoked":
            if state == "REVOKED":
                decision, reason = "LOCAL_STATUS_CONFIRMED", "revocation_visible_in_local_inventory"
            else:
                reason = "revocation_not_reflected_in_local_inventory"
        else:
            reason = "unsupported_alert_type"
    record = {
        "schema": "nexus-node-reconciliation-receipt/1",
        "event_id": event.get("event_id"),
        "event_type": event_type,
        "node_id": node_id,
        "decision": decision,
        "reason": reason,
        "local_state": node.get("state") if node else "NOT_FOUND",
        "last_seen": node.get("last_seen") if node else None,
        "repository": (node.get("metadata") or {}).get("repository") if node else None,
        "reported_revision": (node.get("metadata") or {}).get("software_revision") if node else None,
        "expected_revision": payload.get("current_revision"),
        "observed_at": observed_at or utc_now(),
    }
    return record

def verify_receipt_ledger(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    records: list[dict[str, Any]] = []
    previous = "0" * 64
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        record = json.loads(line)
        if not isinstance(record, dict):
            raise ValueError(f"invalid receipt record at line {line_number}")
        claimed_hash = record.get("receipt_hash")
        unsigned = {k: v for k, v in record.items() if k not in ("receipt_hash", "previous_hash")}
        if record.get("previous_hash") != previous:
            raise ValueError(f"receipt chain break at line {line_number}")
        expected_hash = hashlib.sha256(previous.encode("ascii") + b"\n" + canonical(unsigned)).hexdigest()
        if claimed_hash != expected_hash:
            raise ValueError(f"receipt hash mismatch at line {line_number}")
        records.append(record)
        previous = claimed_hash
    return records

def append_receipts(path: Path, new_records: list[dict[str, Any]]) -> int:
    existing = verify_receipt_ledger(path)
    known = {r.get("event_id") for r in existing}
    previous = existing[-1]["receipt_hash"] if existing else "0" * 64
    path.parent.mkdir(parents=True, exist_ok=True)
    added = 0
    with path.open("a", encoding="utf-8") as stream:
        for item in new_records:
            if not item.get("event_id") or item["event_id"] in known:
                continue
            unsigned = dict(item)
            record = {
                **unsigned,
                "previous_hash": previous,
                "receipt_hash": hashlib.sha256(previous.encode("ascii") + b"\n" + canonical(unsigned)).hexdigest(),
            }
            stream.write(json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
            previous = record["receipt_hash"]
            known.add(item["event_id"])
            added += 1
    return added

def reconcile_once(base_url: str, token: str, ledger_path: Path) -> dict[str, Any]:
    alerts = fetch_json(base_url.rstrip("/") + "/v1/nodes/alerts", token).get("alerts", [])
    inventory = fetch_json(base_url.rstrip("/") + "/v1/nodes", token)
    if not isinstance(alerts, list):
        raise ValueError("invalid node alert feed")
    existing = verify_receipt_ledger(ledger_path)
    known = {r.get("event_id") for r in existing}
    fresh = [event for event in alerts if isinstance(event, dict) and event.get("event_id") not in known]
    receipts = [reconcile_event(event, inventory) for event in fresh]
    added = append_receipts(ledger_path, receipts)
    confirmed = sum(1 for r in receipts if r["decision"] == "LOCAL_STATUS_CONFIRMED")
    return {"observed_at": utc_now(), "alerts_seen": len(alerts), "new_alerts": len(fresh), "receipts_added": added, "locally_confirmed": confirmed, "ledger": str(ledger_path)}

def main() -> int:
    parser = argparse.ArgumentParser(description="Reconcile NEXUS mesh alerts against local signed-heartbeat inventory")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--once", action="store_true")
    group.add_argument("--run", action="store_true")
    parser.add_argument("--interval", type=int, default=30)
    args = parser.parse_args()
    base_url = os.environ.get("NEXUS_MESH_URL", "http://127.0.0.1:8787").rstrip("/")
    token = os.environ.get("NEXUS_MESH_ADMIN_TOKEN", "").strip()
    token_file = Path(os.environ.get("NEXUS_MESH_TOKEN_FILE", str(Path(__file__).resolve().parent / "data" / "api.token"))).expanduser()
    if not token and token_file.is_file():
        token = token_file.read_text(encoding="utf-8").strip()
    ledger = Path(os.environ.get("NEXUS_RECONCILER_LEDGER", str(Path.home() / ".nexus" / "node_reconciliation.jsonl"))).expanduser()
    if not token:
        print("No local mesh API token found; set NEXUS_MESH_ADMIN_TOKEN or protect the runtime data/api.token file", file=sys.stderr)
        return 2
    parsed = urlparse(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        print("NEXUS_MESH_URL is invalid", file=sys.stderr)
        return 2
    if parsed.scheme != "https" and parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        print("NEXUS_MESH_URL must use HTTPS outside localhost", file=sys.stderr)
        return 2
    try:
        if args.once:
            print(json.dumps(reconcile_once(base_url, token, ledger), separators=(",", ":")))
            return 0
        if args.interval < 10 or args.interval > 3600:
            raise ValueError("--interval must be between 10 and 3600 seconds")
        while True:
            try:
                print(json.dumps(reconcile_once(base_url, token, ledger), separators=(",", ":")), flush=True)
            except Exception as exc:
                print(f"NEXUS local reconciliation unavailable: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
            time.sleep(args.interval)
    except Exception as exc:
        print(f"NEXUS reconciler: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
