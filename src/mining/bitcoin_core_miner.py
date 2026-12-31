"""Live Bitcoin Core getblocktemplate miner for CRYPTIC.

Builds a real coinbase transaction, exact SegWit witness commitment, Merkle
root and 80-byte Bitcoin header; scans 64 disjoint logical nonce lanes; then
submits the complete block through Bitcoin Core submitblock.

Credentials are read from Bitcoin Core's .cookie file or environment. They
are never printed or written to receipts. This module does not claim a payout
unless Bitcoin Core accepts the block and the block is subsequently found.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import struct
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .sha256d import scan_nonce_lanes

UINT32_LIMIT = 1 << 32
ZERO32 = b"\x00" * 32


class BitcoinCoreMinerError(RuntimeError):
    pass


def _compact_size(value: int) -> bytes:
    if value < 0:
        raise ValueError("compact_size_negative")
    if value < 253:
        return bytes([value])
    if value <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", value)
    if value <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", value)
    if value <= 0xFFFFFFFFFFFFFFFF:
        return b"\xff" + struct.pack("<Q", value)
    raise ValueError("compact_size_overflow")


def _push(data: bytes) -> bytes:
    size = len(data)
    if size <= 75:
        return bytes([size]) + data
    if size <= 255:
        return b"\x4c" + bytes([size]) + data
    if size <= 65535:
        return b"\x4d" + struct.pack("<H", size) + data
    raise ValueError("script_push_too_large")


def _script_number(value: int) -> bytes:
    if value < 0:
        raise ValueError("negative_script_number")
    if value == 0:
        return b""
    out = bytearray()
    while value:
        out.append(value & 0xFF)
        value >>= 8
    if out[-1] & 0x80:
        out.append(0)
    return bytes(out)


def _push_script_number(value: int) -> bytes:
    if value == 0:
        return b"\\x00"
    if 1 <= value <= 16:
        return bytes([0x50 + value])
    return _push(_script_number(value))


def _dsha(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def compact_to_target(bits: str | int) -> int:
    raw = int(bits, 16) if isinstance(bits, str) else bits
    if isinstance(raw, bool) or not isinstance(raw, int) or not 0 <= raw <= 0xFFFFFFFF:
        raise BitcoinCoreMinerError("invalid_compact_bits")
    size, word = raw >> 24, raw & 0x007FFFFF
    negative = bool(raw & 0x00800000) and word != 0
    overflow = word != 0 and (
        size > 34 or (word > 0xFF and size > 33) or (word > 0xFFFF and size > 32)
    )
    if negative or overflow or word == 0:
        raise BitcoinCoreMinerError("invalid_compact_target")
    target = word >> (8 * (3 - size)) if size <= 3 else word << (8 * (size - 3))
    if not 0 < target < (1 << 256):
        raise BitcoinCoreMinerError("compact_target_out_of_range")
    return target


def _hash_display_to_wire(value: str, field: str) -> bytes:
    if not isinstance(value, str) or len(value) != 64:
        raise BitcoinCoreMinerError(field + "_must_be_64_hex_chars")
    try:
        return bytes.fromhex(value)[::-1]
    except ValueError as exc:
        raise BitcoinCoreMinerError(field + "_invalid_hex") from exc


def _hex_bytes(value: str, field: str) -> bytes:
    try:
        return bytes.fromhex(value)
    except (TypeError, ValueError) as exc:
        raise BitcoinCoreMinerError(field + "_invalid_hex") from exc


def _coinbase_parts(
    height: int,
    extranonce: int,
    flags: bytes,
    payout_script: bytes,
    payout_value: int,
    witness_commitment: bytes | None,
) -> tuple[bytes, bytes, str]:
    """Return (full_tx, txid_wire_bytes, coinbase_script_sig_hex)."""
    if not 0 <= height <= 0x7FFFFFFF:
        raise BitcoinCoreMinerError("block_height_out_of_range")
    if not 0 <= extranonce <= 0xFFFFFFFFFFFFFFFF:
        raise BitcoinCoreMinerError("extranonce_out_of_range")
    height_push = _push_script_number(height)
    extra_push = _push(struct.pack("<Q", extranonce))
    script_sig = height_push + extra_push + bytes(flags)
    if not 2 <= len(script_sig) <= 100:
        raise BitcoinCoreMinerError("coinbase_script_sig_length_out_of_range")
    if not 0 <= payout_value <= 21_000_000 * 100_000_000:
        raise BitcoinCoreMinerError("coinbase_value_out_of_range")
    if not payout_script:
        raise BitcoinCoreMinerError("payout_script_empty")

    outputs = [(payout_value, payout_script)]
    if witness_commitment is not None:
        if len(witness_commitment) != 38 or not witness_commitment.startswith(bytes.fromhex("6a24aa21a9ed")):
            raise BitcoinCoreMinerError("invalid_default_witness_commitment")
        outputs.append((0, witness_commitment))

    version = struct.pack("<I", 2)
    txin = (
        ZERO32 + b"\xff\xff\xff\xff" + _compact_size(len(script_sig))
        + script_sig + b"\xff\xff\xff\xff"
    )
    txout = b"".join(
        struct.pack("<Q", amount) + _compact_size(len(script)) + script
        for amount, script in outputs
    )
    stripped = (
        version + _compact_size(1) + txin + _compact_size(len(outputs))
        + txout + b"\x00\x00\x00\x00"
    )
    if witness_commitment is None:
        full = stripped
    else:
        # SegWit marker/flag and one 32-byte coinbase witness reserved value.
        full = (
            version + b"\x00\x01" + _compact_size(1) + txin
            + _compact_size(len(outputs)) + txout
            + b"\x01\x20" + ZERO32 + b"\x00\x00\x00\x00"
        )
    return full, _dsha(stripped), script_sig.hex()


def _merkle_root(txids_display: list[str]) -> bytes:
    if not txids_display:
        raise BitcoinCoreMinerError("empty_block_transaction_set")
    layer = [_hash_display_to_wire(item, "transaction_txid") for item in txids_display]
    while len(layer) > 1:
        if len(layer) & 1:
            layer.append(layer[-1])
        layer = [_dsha(layer[i] + layer[i + 1]) for i in range(0, len(layer), 2)]
    return layer[0]


def _serialize_header(template: dict[str, Any], merkle_wire: bytes, nonce: int) -> bytes:
    if len(merkle_wire) != 32 or not 0 <= nonce < UINT32_LIMIT:
        raise BitcoinCoreMinerError("header_field_out_of_range")
    version = int(template["version"])
    timestamp = int(template["curtime"])
    bits = int(str(template["bits"]), 16)
    if not all(0 <= item <= 0xFFFFFFFF for item in (version, timestamp, bits)):
        raise BitcoinCoreMinerError("header_uint32_field_out_of_range")
    return (
        struct.pack("<I", version)
        + _hash_display_to_wire(str(template["previousblockhash"]), "previousblockhash")
        + merkle_wire
        + struct.pack("<III", timestamp, bits, nonce)
    )


def _block_bytes(header: bytes, coinbase_tx: bytes, transactions: list[dict[str, Any]]) -> bytes:
    if len(header) != 80:
        raise BitcoinCoreMinerError("header_not_80_bytes")
    txs = [coinbase_tx]
    for item in transactions:
        if not isinstance(item, dict) or not isinstance(item.get("data"), str):
            raise BitcoinCoreMinerError("template_transaction_missing_data")
        txs.append(_hex_bytes(item["data"], "template_transaction"))
    return header + _compact_size(len(txs)) + b"".join(txs)


@dataclass(frozen=True)
class MiningSubmission:
    status: str
    block_hash: str
    height: int
    nonce: int
    extranonce: int
    attempts: int
    target: str
    coinbase_value_sats: int
    payout_script_pubkey: str
    submitblock_result: Any
    confirmation: dict[str, Any] | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "CRYPTIC-BITCOIN-CORE-MINING-RECEIPT/1",
            "status": self.status,
            "block_hash": self.block_hash,
            "height": self.height,
            "nonce": self.nonce,
            "nonce_hex": f"{self.nonce:08x}",
            "extranonce": self.extranonce,
            "attempts": self.attempts,
            "target": self.target,
            "coinbase_value_sats": self.coinbase_value_sats,
            "payout_script_pubkey": self.payout_script_pubkey,
            "submitblock_result": self.submitblock_result,
            "confirmation": self.confirmation,
        }


class BitcoinCoreRPC:
    def __init__(
        self,
        url: str = "http://127.0.0.1:8332/",
        *,
        cookie_file: str | None = None,
        username: str | None = None,
        password: str | None = None,
        timeout: float = 30.0,
        opener: Callable[..., Any] | None = None,
    ) -> None:
        if not url.startswith(("http://", "https://")):
            raise ValueError("rpc_url_must_be_http_or_https")
        if timeout <= 0:
            raise ValueError("rpc_timeout_must_be_positive")
        self.url = url
        self.cookie_file = Path(cookie_file).expanduser() if cookie_file else None
        self.username = username if username is not None else os.getenv("BITCOIN_RPC_USER")
        self.password = password if password is not None else os.getenv("BITCOIN_RPC_PASSWORD")
        self.timeout = timeout
        self.opener = opener or urllib.request.urlopen
        self._request_id = 0

    def _authorization(self) -> str:
        if self.cookie_file is not None:
            try:
                credential = self.cookie_file.read_text(encoding="utf-8").strip()
            except OSError as exc:
                raise BitcoinCoreMinerError("rpc_cookie_unreadable") from exc
        else:
            credential = ""
        if not credential and self.username is not None and self.password is not None:
            credential = self.username + ":" + self.password
        if not credential or ":" not in credential:
            raise BitcoinCoreMinerError("rpc_authentication_not_configured")
        return "Basic " + base64.b64encode(credential.encode("utf-8")).decode("ascii")

    def call(self, method: str, params: list[Any] | None = None) -> Any:
        self._request_id += 1
        body = json.dumps({
            "jsonrpc": "1.0", "id": self._request_id,
            "method": method, "params": params or [],
        }, separators=(",", ":")).encode("utf-8")
        request = urllib.request.Request(
            self.url, data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": self._authorization(),
            },
            method="POST",
        )
        try:
            with self.opener(request, timeout=self.timeout) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise BitcoinCoreMinerError(f"rpc_http_error_{exc.code}") from exc
        except (urllib.error.URLError, TimeoutError, OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise BitcoinCoreMinerError("rpc_transport_or_json_failure") from exc
        if not isinstance(payload, dict) or payload.get("id") != self._request_id:
            raise BitcoinCoreMinerError("rpc_response_id_mismatch")
        if payload.get("error") is not None:
            error = payload["error"]
            code = error.get("code") if isinstance(error, dict) else "unknown"
            raise BitcoinCoreMinerError(f"rpc_method_failed_{method}_{code}")
        return payload.get("result")


def _template_transaction_txids(template: dict[str, Any]) -> list[str]:
    txids = []
    for item in template.get("transactions", []):
        txid = item.get("txid") if isinstance(item, dict) else None
        if not isinstance(txid, str):
            raise BitcoinCoreMinerError("template_transaction_missing_txid")
        txids.append(txid)
    return txids


def _payout_script(rpc: BitcoinCoreRPC, address: str | None, script_hex: str | None) -> bytes:
    if bool(address) == bool(script_hex):
        raise BitcoinCoreMinerError("provide_exactly_one_payout_address_or_script")
    if script_hex:
        script = _hex_bytes(script_hex, "payout_script")
        if not script:
            raise BitcoinCoreMinerError("payout_script_empty")
        return script
    info = rpc.call("getaddressinfo", [address])
    if not isinstance(info, dict) or not isinstance(info.get("scriptPubKey"), str):
        raise BitcoinCoreMinerError("bitcoin_core_did_not_return_payout_script")
    if info.get("isvalid") is False:
        raise BitcoinCoreMinerError("payout_address_invalid")
    return _hex_bytes(info["scriptPubKey"], "payout_script")


def mine_with_bitcoin_core(
    rpc: BitcoinCoreRPC,
    *,
    payout_address: str | None = None,
    payout_script_hex: str | None = None,
    lanes: int = 64,
    workers: int = 1,
    window_size: int = 250_000,
    max_attempts: int = 0,
    poll_seconds: float = 2.0,
    max_templates: int = 0,
    on_event: Callable[[dict[str, Any]], Any] | None = None,
) -> MiningSubmission | None:
    """Mine against Bitcoin Core until a block is accepted or a limit is hit.

    max_attempts=0 and max_templates=0 mean unbounded operation. A template
    tip change resets the nonce cursor. Exhausting uint32 increments the
    coinbase extranonce, rebuilding the coinbase and Merkle root.
    """
    if not 1 <= lanes <= 256 or workers < 1 or not 1 <= window_size <= UINT32_LIMIT:
        raise ValueError("invalid_lane_worker_or_window_configuration")
    if max_attempts < 0 or max_templates < 0 or poll_seconds < 0:
        raise ValueError("invalid_mining_limit")
    payout_script = _payout_script(rpc, payout_address, payout_script_hex)
    total_attempts = 0
    templates_seen = 0
    last_tip = None
    nonce_cursor = 0
    extranonce = 0

    while not max_templates or templates_seen < max_templates:
        template = rpc.call("getblocktemplate", [{"rules": ["segwit"]}])
        if not isinstance(template, dict):
            raise BitcoinCoreMinerError("getblocktemplate_returned_non_object")
        required = ("height", "previousblockhash", "version", "curtime", "bits", "coinbasevalue")
        if any(key not in template for key in required):
            raise BitcoinCoreMinerError("template_missing_required_field")
        tip = template["previousblockhash"]
        if tip != last_tip:
            nonce_cursor = 0
            extranonce = 0
            last_tip = tip
        templates_seen += 1

        target = compact_to_target(str(template["bits"]))
        flags_hex = template.get("coinbaseaux", {}).get("flags", "")
        flags = _hex_bytes(flags_hex, "coinbaseaux_flags") if flags_hex else b""
        commitment_hex = template.get("default_witness_commitment")
        commitment = _hex_bytes(commitment_hex, "witness_commitment") if commitment_hex else None
        txids = _template_transaction_txids(template)
        if commitment is not None:
            # Coinbase txid is independent of witness; witness commitment is
            # already supplied by Core for the template's non-coinbase tx set.
            pass

        while nonce_cursor < UINT32_LIMIT:
            coinbase, coinbase_txid_wire, script_sig_hex = _coinbase_parts(
                int(template["height"]), extranonce, flags, payout_script,
                int(template["coinbasevalue"]), commitment,
            )
            merkle_wire = _merkle_root([coinbase_txid_wire[::-1].hex()] + txids)
            # _merkle_root accepts display-order hashes and converts to wire.
            # coinbase_txid_wire[::-1].hex() is the conventional display txid.
            header = _serialize_header(template, merkle_wire, 0)
            right = min(nonce_cursor + window_size, UINT32_LIMIT)
            result = scan_nonce_lanes(
                header, target, nonce_cursor, right,
                lanes=lanes, workers=workers, optimized=True, max_candidates=1,
            )
            total_attempts += result.attempts
            if on_event:
                on_event({
                    "event": "window_scanned",
                    "height": int(template["height"]),
                    "previousblockhash": tip,
                    "nonce_start": nonce_cursor,
                    "nonce_stop": right,
                    "attempts": result.attempts,
                    "total_attempts": total_attempts,
                    "logical_lanes": lanes,
                    "workers": result.workers,
                    "candidate_count": len(result.candidates),
                    "extranonce": extranonce,
                })
            if result.candidates:
                candidate = result.candidates[0]
                solved_header = _serialize_header(template, merkle_wire, candidate.nonce)
                block = _block_bytes(solved_header, coinbase, template.get("transactions", []))
                digest = _dsha(solved_header)
                block_hash = digest[::-1].hex()
                # Independent exact pre-submit target check.
                if int.from_bytes(digest, "little") > target:
                    raise BitcoinCoreMinerError("candidate_failed_independent_target_check")
                submission = rpc.call("submitblock", [block.hex()])
                if submission is not None:
                    if on_event:
                        on_event({
                            "event": "block_rejected",
                            "block_hash": block_hash,
                            "reason": submission,
                        })
                    return None
                try:
                    confirmation = rpc.call("getblockheader", [block_hash, True])
                except BitcoinCoreMinerError:
                    confirmation = None
                receipt = MiningSubmission(
                    status="SUBMITTED_ACCEPTED",
                    block_hash=block_hash,
                    height=int(template["height"]),
                    nonce=candidate.nonce,
                    extranonce=extranonce,
                    attempts=total_attempts,
                    target=f"{target:064x}",
                    coinbase_value_sats=int(template["coinbasevalue"]),
                    payout_script_pubkey=payout_script.hex(),
                    submitblock_result=submission,
                    confirmation=confirmation if isinstance(confirmation, dict) else None,
                )
                if on_event:
                    on_event({"event": "block_accepted", **receipt.to_dict()})
                return receipt

            nonce_cursor = right
            if max_attempts and total_attempts >= max_attempts:
                return None
            if nonce_cursor >= UINT32_LIMIT:
                extranonce += 1
                nonce_cursor = 0
                if extranonce > 0xFFFFFFFFFFFFFFFF:
                    raise BitcoinCoreMinerError("coinbase_extranonce_exhausted")
            # Re-fetch after each window to detect a new chain tip and update
            # the transaction set/time/target. Preserve cursor only on same tip.
            break

        if max_attempts and total_attempts >= max_attempts:
            return None
        if poll_seconds:
            time.sleep(poll_seconds)
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="CRYPTIC live Bitcoin Core GBT miner (64 logical lanes by default)"
    )
    parser.add_argument("--rpc-url", default=os.getenv("BITCOIN_RPC_URL", "http://127.0.0.1:8332/"))
    parser.add_argument("--cookie-file", default=os.getenv("BITCOIN_RPC_COOKIE"))
    parser.add_argument("--payout-address", default=os.getenv("BITCOIN_PAYOUT_ADDRESS"))
    parser.add_argument("--payout-script", default=os.getenv("BITCOIN_PAYOUT_SCRIPT"))
    parser.add_argument("--lanes", type=int, default=64)
    parser.add_argument("--workers", type=int, default=max(1, min(8, os.cpu_count() or 1)))
    parser.add_argument("--window-size", type=int, default=250_000)
    parser.add_argument("--max-attempts", type=int, default=0)
    parser.add_argument("--max-templates", type=int, default=0)
    parser.add_argument("--poll-seconds", type=float, default=2.0)
    args = parser.parse_args(argv)
    try:
        rpc = BitcoinCoreRPC(args.rpc_url, cookie_file=args.cookie_file)
        info = rpc.call("getblockchaininfo")
        if not isinstance(info, dict) or info.get("chain") not in ("main", "test", "signet", "regtest"):
            raise BitcoinCoreMinerError("bitcoin_core_chain_identity_unavailable")
        print(json.dumps({
            "event": "connected",
            "chain": info["chain"],
            "blocks": info.get("blocks"),
            "lanes": args.lanes,
            "workers": args.workers,
        }, sort_keys=True), flush=True)
        def emit(item: dict[str, Any]) -> None:
            print(json.dumps(item, sort_keys=True), flush=True)
        receipt = mine_with_bitcoin_core(
            rpc,
            payout_address=args.payout_address,
            payout_script_hex=args.payout_script,
            lanes=args.lanes,
            workers=args.workers,
            window_size=args.window_size,
            max_attempts=args.max_attempts,
            poll_seconds=args.poll_seconds,
            max_templates=args.max_templates,
            on_event=emit,
        )
        if receipt is None:
            print(json.dumps({"status": "STOPPED_WITHOUT_ACCEPTED_BLOCK"}))
            return 2
        print(json.dumps(receipt.to_dict(), sort_keys=True, indent=2))
        return 0
    except KeyboardInterrupt:
        print(json.dumps({"status": "INTERRUPTED"}))
        return 130
    except (BitcoinCoreMinerError, ValueError, TypeError, OSError) as exc:
        parser.exit(2, f"bitcoin-core-miner: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())
