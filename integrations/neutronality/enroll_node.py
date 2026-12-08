#!/usr/bin/env python3
"""Gateway-only operator CLI for explicit NEXUS device enrollment."""
from __future__ import annotations
import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

MAX_RESPONSE = 64 * 1024

def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def load_admin_token() -> str:
    token = os.environ.get("NEXUS_MESH_ADMIN_TOKEN", "").strip()
    if token:
        return token
    token_file = Path(os.environ.get("NEXUS_MESH_TOKEN_FILE", str(Path(__file__).resolve().parent / "data" / "api.token"))).expanduser()
    if token_file.is_file():
        return token_file.read_text(encoding="utf-8").strip()
    raise RuntimeError("local mesh API token file not found")

def post_enrollment(url: str, token: str, payload: dict[str, Any]) -> dict[str, Any]:
    request = urllib.request.Request(
        url.rstrip("/") + "/v1/nodes/enroll",
        data=canonical(payload),
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)
    opener = urllib.request.build_opener(NoRedirect)
    with opener.open(request, timeout=10) as response:
        raw = response.read(MAX_RESPONSE + 1)
        if len(raw) > MAX_RESPONSE:
            raise ValueError("mesh enrollment response exceeds size limit")
        result = json.loads(raw.decode("utf-8"))
        if not isinstance(result, dict) or not isinstance(result.get("credential"), str):
            raise ValueError("mesh enrollment returned an invalid credential response")
        return result

def save_credential_file(result: dict[str, Any], output: Path) -> Path:
    output = output.expanduser()
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(result, stream, sort_keys=True, separators=(",", ":"))
            stream.write("\\n")
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        try: output.unlink()
        except OSError: pass
        raise
    return output

def main() -> int:
    parser = argparse.ArgumentParser(description="Enroll one device from the local NEXUS gateway")
    parser.add_argument("--node-id", required=True)
    parser.add_argument("--device-name", required=True)
    parser.add_argument("--platform", required=True)
    parser.add_argument("--architecture", required=True)
    parser.add_argument("--repository", default="unknown")
    parser.add_argument("--software-revision", default="unknown")
    parser.add_argument("--agent-version", default="1.0.0")
    parser.add_argument("--capability", action="append", default=[])
    parser.add_argument("--health", choices=("OK", "DEGRADED", "UNKNOWN"), default="UNKNOWN")
    parser.add_argument("--url", default="http://127.0.0.1:8787")
    parser.add_argument("--output", help="one-time credential file path; defaults to ~/.nexus/enrollments/<node-id>.json")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,63}", args.node_id):
        print("invalid node id", file=sys.stderr)
        return 2
    parsed = urlparse(args.url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        print("invalid mesh URL", file=sys.stderr)
        return 2
    if parsed.scheme != "https" and parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        print("remote enrollment requires HTTPS", file=sys.stderr)
        return 2
    metadata = {
        "device_name": args.device_name,
        "platform": args.platform,
        "architecture": args.architecture,
        "agent_version": args.agent_version,
        "repository": args.repository,
        "software_revision": args.software_revision,
        "capabilities": args.capability or ["mesh.heartbeat"],
        "health": args.health,
    }
    try:
        result = post_enrollment(args.url, load_admin_token(), {"node_id": args.node_id, "metadata": metadata})
        output = save_credential_file(result, Path(args.output or (Path.home() / ".nexus" / "enrollments" / (args.node_id + ".json"))))
        print(json.dumps({"node_id": result["node_id"], "credential_file": str(output), "secret_shown": False}, separators=(",", ":")))
        return 0
    except FileExistsError:
        print("credential output already exists; choose a new path and do not overwrite an existing node credential", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"NEXUS enrollment failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
