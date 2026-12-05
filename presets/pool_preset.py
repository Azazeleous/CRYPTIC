from __future__ import annotations
import argparse
import json
import os
from dataclasses import asdict
from typing import Any
from src.mining.sha256d import scan_nonce_range, verify_candidate

POOL_PRESET: dict[str, Any] = {
    "pool_id": "antpool",
    "display_name": "AntPool BTC",
    "pool_enabled": false,
    "coin": "BTC",
    "algorithm": "sha256d",
    "consensus": "Bitcoin proof-of-work",
    "protocol": "stratum-v1-plaintext-listed-endpoint",
    "host": "stratum.antpool.com",
    "port": 3333,
    "backup": {
        "protocol": "stratum-v1-transport-unverified",
        "host": "stratum.antpool.com",
        "port": 443
    },
    "payout_scheme": "PPS+/PPLNS",
    "security": {
        "require_authenticated_encryption": true,
        "transport_security": null,
        "minimum_tls": "TLSv1.2",
        "certificate_verification": true,
        "plaintext_stratum_v1": false
    },
    "auth_env": "CRYPTIC_ANTPOOL_WORKER",
    "workflow": {
        "job": "subscribe_authorize_receive_notify",
        "work": "canonical_80_byte_header_and_target",
        "compute": "sha256d_cpu_adaptive_chunks",
        "verify": "independent_full_header_sha256d",
        "submit": "provider_stratum_adapter",
        "submission_adapter": "external_stratum_adapter_required",
        "failover": "disabled_until_tls_endpoint_confirmed"
    }
}

MAX_ATTEMPTS = 100_000_000
DEFAULT_ATTEMPTS = 1_000_000

def validate_preset() -> None:
    required = ("pool_id", "coin", "algorithm", "protocol", "host", "port", "security", "workflow")
    if any(key not in POOL_PRESET for key in required):
        raise ValueError("pool_preset_incomplete")
    if POOL_PRESET["coin"] != "BTC" or POOL_PRESET["algorithm"] != "sha256d":
        raise ValueError("consensus_profile_mismatch")
    if POOL_PRESET["port"] < 1 or POOL_PRESET["port"] > 65535:
        raise ValueError("pool_port_invalid")
    if POOL_PRESET["security"]["require_authenticated_encryption"] and not POOL_PRESET["security"]["transport_security"]:
        raise ValueError("pool_transport_not_secure")
    if POOL_PRESET["pool_enabled"] and not POOL_PRESET["security"]["require_authenticated_encryption"]:
        raise ValueError("insecure_pool_profile_refused")

def mine_window(header_hex: str, target: int, start_nonce: int = 0, attempts: int = DEFAULT_ATTEMPTS, workers: int = 1, chunk_size: int = 50_000) -> dict[str, Any]:
    validate_preset()
    if not isinstance(header_hex, str) or len(header_hex) != 160:
        raise ValueError("header_hex_must_encode_80_bytes")
    if isinstance(attempts, bool) or not isinstance(attempts, int) or not 1 <= attempts <= MAX_ATTEMPTS:
        raise ValueError("attempts_out_of_bounds")
    if isinstance(start_nonce, bool) or not isinstance(start_nonce, int) or not 0 <= start_nonce <= (1 << 32):
        raise ValueError("nonce_start_invalid")
    if start_nonce + attempts > (1 << 32):
        raise ValueError("nonce_range_overflow")
    if isinstance(workers, bool) or not isinstance(workers, int) or workers < 1:
        raise ValueError("workers_invalid")
    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size < 1:
        raise ValueError("chunk_size_invalid")
    header = bytes.fromhex(header_hex)
    result = scan_nonce_range(header, target, start_nonce, start_nonce + attempts, workers=min(workers, os.cpu_count() or 1), chunk_size=chunk_size, optimized=True, max_candidates=1)
    candidate = result.candidates[0] if result.candidates else None
    verified = candidate is None or verify_candidate(header, candidate, target)
    if not verified:
        raise RuntimeError("independent_candidate_verification_failed")
    return {
        "schema": "CRYPTIC-POOL-MINER-PRESET/1",
        "pool_id": POOL_PRESET["pool_id"],
        "coin": POOL_PRESET["coin"],
        "algorithm": POOL_PRESET["algorithm"],
        "consensus": POOL_PRESET["consensus"],
        "pool_enabled": POOL_PRESET["pool_enabled"],
        "pool_transport": POOL_PRESET["protocol"],
        "attempts": result.attempts,
        "elapsed_seconds": result.elapsed_seconds,
        "hashes_per_second": result.hashes_per_second,
        "workers": result.workers,
        "nonce_range": [start_nonce, start_nonce + attempts],
        "candidate": asdict(candidate) if candidate is not None else None,
        "independent_verification": verified,
        "submission_adapter": POOL_PRESET["workflow"]["submission_adapter"],
        "receipt": {
            "header_sha256": __import__("hashlib").sha256(header).hexdigest(),
            "target_hex": hex(target),
            "candidate_found": candidate is not None
        }
    }

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--header-hex", required=True)
    parser.add_argument("--target", required=True, type=lambda value: int(value, 0))
    parser.add_argument("--start", type=int, default=0)
    parser.add_argument("--attempts", type=int, default=DEFAULT_ATTEMPTS)
    parser.add_argument("--workers", type=int, default=min(4, os.cpu_count() or 1))
    parser.add_argument("--chunk-size", type=int, default=50_000)
    args = parser.parse_args()
    print(json.dumps(mine_window(args.header_hex, args.target, args.start, args.attempts, args.workers, args.chunk_size), sort_keys=True, indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
