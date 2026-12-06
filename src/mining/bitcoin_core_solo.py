"""Self-contained Bitcoin Core solo-mining runtime for CRYPTIC.

Bitcoin Core remains the consensus authority. CRYPTIC obtains getblocktemplate
work, constructs a consensus-format coinbase/block, scans SHA-256d nonces,
independently recomputes candidates, submits blocks, and records hash-chained
receipts. No pool/Stratum path is used.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import signal
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from src.mining.bitcoin_receipt import compact_to_target
from src.mining.sha256d import scan_nonce_range, verify_candidate

UINT32_LIMIT = 1 << 32
UINT64_LIMIT = 1 << 64


class SoloMiningError(RuntimeError):
    pass


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def compact_size(value: int) -> bytes:
    if not 0 <= value < (1 << 64):
        raise SoloMiningError("compact_size_out_of_range")
    if value < 253:
        return bytes([value])
    if value <= 0xffff:
        return b"\xfd" + struct.pack("<H", value)
    if value <= 0xffffffff:
        return b"\xfe" + struct.pack("<I", value)
    return b"\xff" + struct.pack("<Q", value)


def push_data(data: bytes) -> bytes:
    size = len(data)
    if size <= 75:
        return bytes([size]) + data
    if size <= 255:
        return b"\x4c" + bytes([size]) + data
    if size <= 65535:
        return b"\x4d" + struct.pack("<H", size) + data
    raise SoloMiningError("coinbase_push_too_large")


def script_number(value: int) -> bytes:
    if value < 0:
        raise SoloMiningError("negative_block_height")
    if value == 0:
        return b""
    out = bytearray()
    while value:
        out.append(value & 0xff)
        value >>= 8
    if out[-1] & 0x80:
        out.append(0)
    return bytes(out)


def double_sha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def merkle_root_internal(txids_display: list[str]) -> bytes:
    if not txids_display:
        raise SoloMiningError("block_template_has_no_transactions")
    level = []
    for txid in txids_display:
        if len(txid) != 64:
            raise SoloMiningError("template_txid_invalid_length")
        try:
            level.append(bytes.fromhex(txid)[::-1])
        except ValueError as exc:
            raise SoloMiningError("template_txid_invalid_hex") from exc
    while len(level) > 1:
        if len(level) & 1:
            level.append(level[-1])
        level = [double_sha256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


@dataclass(frozen=True)
class CoinbaseTransaction:
    stripped: bytes
    full: bytes
    txid_internal: bytes


def build_coinbase(*, height: int, value_sats: int, payout_script: bytes,
                   extranonce: int, flags: bytes = b"",
                   witness_commitment_script: bytes | None = None) -> CoinbaseTransaction:
    if not 0 <= value_sats < (1 << 63):
        raise SoloMiningError("coinbase_value_out_of_range")
    if not 0 <= extranonce < UINT64_LIMIT:
        raise SoloMiningError("extranonce_out_of_range")
    script_sig = push_data(script_number(height)) + push_data(struct.pack("<Q", extranonce)) + bytes(flags)
    if len(script_sig) > 100:
        raise SoloMiningError("coinbase_script_sig_exceeds_100_bytes")

    tx_version = struct.pack("<I", 2)
    txin = (b"\x01" + (b"\x00" * 32) + b"\xff\xff\xff\xff"
            + compact_size(len(script_sig)) + script_sig + b"\xff\xff\xff\xff")
    outputs = [(value_sats, bytes(payout_script))]
    if witness_commitment_script is not None:
        if not witness_commitment_script.startswith(bytes.fromhex("6a24aa21a9ed")):
            raise SoloMiningError("witness_commitment_script_invalid")
        outputs.append((0, bytes(witness_commitment_script)))
    txout = compact_size(len(outputs))
    for amount, script in outputs:
        txout += struct.pack("<Q", amount) + compact_size(len(script)) + script
    locktime = b"\x00\x00\x00\x00"
    stripped = tx_version + txin + txout + locktime
    if witness_commitment_script is None:
        full = stripped
    else:
        # One coinbase input witness stack item: 32-byte reserved value.
        witness = b"\x01\x20" + (b"\x00" * 32)
        full = tx_version + b"\x00\x01" + txin + txout + witness + locktime
    return CoinbaseTransaction(stripped=stripped, full=full,
                                txid_internal=double_sha256(stripped))


def build_header(template: dict, merkle_internal: bytes, timestamp: int, nonce: int) -> bytes:
    try:
        previous = bytes.fromhex(template["previousblockhash"])[::-1]
        bits = int(template["bits"], 16)
        version = int(template["version"])
    except (KeyError, TypeError, ValueError) as exc:
        raise SoloMiningError("block_template_header_fields_invalid") from exc
    if len(previous) != 32 or len(merkle_internal) != 32:
        raise SoloMiningError("block_header_hash_field_invalid")
    if not 0 <= version < UINT32_LIMIT or not 0 <= timestamp < UINT32_LIMIT:
        raise SoloMiningError("block_header_uint32_field_invalid")
    if not 0 <= nonce < UINT32_LIMIT:
        raise SoloMiningError("nonce_out_of_range")
    return (struct.pack("<I", version) + previous + merkle_internal
            + struct.pack("<III", timestamp, bits, nonce))


def assemble_block(header: bytes, coinbase: CoinbaseTransaction,
                   transactions: list[dict]) -> bytes:
    tx_data = []
    for item in transactions:
        try:
            raw = bytes.fromhex(item["data"])
        except (KeyError, TypeError, ValueError) as exc:
            raise SoloMiningError("template_transaction_data_invalid") from exc
        tx_data.append(raw)
    count = 1 + len(tx_data)
    return header + compact_size(count) + coinbase.full + b"".join(tx_data)


class BitcoinCoreRPC:
    """Small authenticated JSON-RPC client; credentials never enter logs."""

    def __init__(self, url: str, *, cookie_file: str | None = None,
                 rpc_user: str | None = None, rpc_password: str | None = None,
                 timeout: float = 30.0):
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise SoloMiningError("rpc_url_must_be_http_or_https")
        local = parsed.hostname in ("127.0.0.1", "::1", "localhost")
        if parsed.scheme == "http" and not local:
            raise SoloMiningError("remote_rpc_requires_https")
        if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
            raise SoloMiningError("rpc_url_must_not_embed_credentials_or_query")
        if parsed.path not in ("", "/"):
            raise SoloMiningError("rpc_url_wallet_or_custom_paths_not_supported")
        if not local and rpc_user is None:
            raise SoloMiningError("remote_rpc_requires_explicit_rpc_user_and_password")
        if (rpc_user is None) != (rpc_password is None):
            raise SoloMiningError("rpc_user_and_password_must_be_set_together")
        self.url = url
        self.cookie_file = Path(cookie_file).expanduser() if cookie_file else None
        self.rpc_user = rpc_user
        self.rpc_password = rpc_password
        self.timeout = float(timeout)
        self._request_id = 0

    def _authorization(self) -> str:
        if self.rpc_user is not None:
            import base64
            token = (self.rpc_user + ":" + str(self.rpc_password)).encode()
            return "Basic " + base64.b64encode(token).decode("ascii")
        cookie = self.cookie_file
        if cookie is None:
            default = Path.home() / ".bitcoin" / ".cookie"
            cookie = default
        try:
            token = cookie.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise SoloMiningError("bitcoin_core_cookie_unavailable") from exc
        if ":" not in token:
            raise SoloMiningError("bitcoin_core_cookie_format_invalid")
        import base64
        return "Basic " + base64.b64encode(token.encode()).decode("ascii")

    def call(self, method: str, params: list | None = None) -> Any:
        self._request_id += 1
        payload = _canonical({"jsonrpc": "2.0", "id": self._request_id,
                              "method": method, "params": params or []})
        request = urllib.request.Request(
            self.url, data=payload,
            headers={"Authorization": self._authorization(),
                     "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = response.read()
        except urllib.error.HTTPError as exc:
            # Never include response headers or request authorization in errors.
            raise SoloMiningError("bitcoin_core_rpc_http_" + str(exc.code)) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise SoloMiningError("bitcoin_core_rpc_connection_failed") from exc
        try:
            result = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SoloMiningError("bitcoin_core_rpc_response_invalid_json") from exc
        if result.get("error") is not None:
            error = result["error"]
            code = error.get("code", "unknown") if isinstance(error, dict) else "unknown"
            raise SoloMiningError("bitcoin_core_rpc_error_" + str(code))
        return result.get("result")


class HashChainLedger:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.verify()

    def verify(self) -> str:
        previous = "0" * 64
        if not self.path.exists():
            return previous
        with self.path.open("r", encoding="utf-8") as stream:
            for line_number, line in enumerate(stream, 1):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                    claimed = record.pop("record_hash")
                except (json.JSONDecodeError, KeyError) as exc:
                    raise SoloMiningError("receipt_ledger_malformed_line_" + str(line_number)) from exc
                if record.get("previous_record_hash") != previous:
                    raise SoloMiningError("receipt_ledger_chain_break_line_" + str(line_number))
                actual = hashlib.sha256(_canonical(record)).hexdigest()
                if actual != claimed:
                    raise SoloMiningError("receipt_ledger_hash_mismatch_line_" + str(line_number))
                previous = claimed
        return previous

    def append(self, payload: dict) -> dict:
        previous = self.verify()
        record = {"schema": "CRYPTIC-SOLO-RECEIPT/1",
                  "previous_record_hash": previous, **payload}
        digest = hashlib.sha256(_canonical(record)).hexdigest()
        record["record_hash"] = digest
        with self.path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        return record


def write_checkpoint(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + ".tmp")
    with temp.open("w", encoding="utf-8") as stream:
        json.dump(state, stream, sort_keys=True, separators=(",", ":"))
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temp, path)


def read_checkpoint(path: Path) -> dict:
    if not path.exists():
        return {"template_id": None, "next_nonce": 0, "extranonce": 0, "timestamp": 0}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SoloMiningError("checkpoint_unreadable") from exc
    if not isinstance(value, dict):
        raise SoloMiningError("checkpoint_schema_invalid")
    next_nonce = value.get("next_nonce", 0)
    extranonce = value.get("extranonce", 0)
    timestamp = value.get("timestamp", 0)
    if (isinstance(next_nonce, bool) or not isinstance(next_nonce, int)
            or not 0 <= next_nonce <= UINT32_LIMIT):
        raise SoloMiningError("checkpoint_next_nonce_invalid")
    if (isinstance(extranonce, bool) or not isinstance(extranonce, int)
            or not 0 <= extranonce < UINT64_LIMIT):
        raise SoloMiningError("checkpoint_extranonce_invalid")
    if (isinstance(timestamp, bool) or not isinstance(timestamp, int)
            or not 0 <= timestamp < UINT32_LIMIT):
        raise SoloMiningError("checkpoint_timestamp_invalid")
    template_id = value.get("template_id")
    if template_id is not None and (not isinstance(template_id, str) or len(template_id) != 64):
        raise SoloMiningError("checkpoint_template_id_invalid")
    return {"template_id": template_id, "next_nonce": next_nonce,
            "extranonce": extranonce, "timestamp": timestamp}


@dataclass
class SoloConfig:
    rpc_url: str = "http://127.0.0.1:8332"
    cookie_file: str | None = None
    payout_address: str = ""
    expected_chain: str = "main"
    workers: int = 1
    chunk_size: int = 50000
    max_attempts_per_cycle: int = 1000000
    rpc_timeout: float = 30.0
    state_dir: str = "var/solo"
    allow_initial_block_download: bool = False
    manage_bitcoind: bool = False
    bitcoind_path: str = "bitcoind"
    datadir: str = "~/.bitcoin"
    bitcoin_conf: str | None = None
    node_start_timeout: float = 90.0

    @classmethod
    def load(cls, path: str | None) -> "SoloConfig":
        if not path:
            return cls()
        try:
            raw = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise SoloMiningError("config_file_unreadable") from exc
        if not isinstance(raw, dict):
            raise SoloMiningError("config_root_must_be_object")
        allowed = set(cls.__dataclass_fields__)
        if set(raw) - allowed:
            raise SoloMiningError("config_contains_unknown_fields")
        return cls(**raw)

    def validate(self) -> None:
        if not self.payout_address:
            raise SoloMiningError("payout_address_required_configure_your_own_address")
        if self.expected_chain not in ("main", "test", "testnet4", "regtest"):
            raise SoloMiningError("expected_chain_invalid")
        if not isinstance(self.rpc_url, str) or not self.rpc_url:
            raise SoloMiningError("rpc_url_required")
        if (isinstance(self.rpc_timeout, bool) or not isinstance(self.rpc_timeout, (int, float))
                or not math.isfinite(self.rpc_timeout) or self.rpc_timeout <= 0):
            raise SoloMiningError("rpc_timeout_must_be_positive")
        if not isinstance(self.allow_initial_block_download, bool):
            raise SoloMiningError("allow_initial_block_download_must_be_boolean")
        if not isinstance(self.bitcoind_path, str) or not self.bitcoind_path:
            raise SoloMiningError("bitcoind_path_required")
        if not isinstance(self.datadir, str) or not self.datadir:
            raise SoloMiningError("datadir_required")
        if isinstance(self.workers, bool) or not isinstance(self.workers, int) or self.workers < 1:
            raise SoloMiningError("workers_must_be_positive")
        if isinstance(self.chunk_size, bool) or not isinstance(self.chunk_size, int) or self.chunk_size < 1:
            raise SoloMiningError("chunk_size_must_be_positive")
        if isinstance(self.max_attempts_per_cycle, bool) or not isinstance(self.max_attempts_per_cycle, int) or self.max_attempts_per_cycle < 1:
            raise SoloMiningError("max_attempts_per_cycle_must_be_positive")
        if not isinstance(self.manage_bitcoind, bool):
            raise SoloMiningError("manage_bitcoind_must_be_boolean")
        if (not isinstance(self.node_start_timeout, (int, float))
                or isinstance(self.node_start_timeout, bool)
                or not math.isfinite(self.node_start_timeout) or self.node_start_timeout <= 0):
            raise SoloMiningError("node_start_timeout_must_be_positive")


class BitcoinCoreSoloMiner:
    def __init__(self, config: SoloConfig):
        config.validate()
        self.config = config
        cookie_file = config.cookie_file
        if cookie_file is None:
            chain_subdir = {
                "main": "", "test": "testnet3", "testnet4": "testnet4",
                "regtest": "regtest",
            }[config.expected_chain]
            base = Path(config.datadir).expanduser()
            cookie_file = str(base / chain_subdir / ".cookie" if chain_subdir else base / ".cookie")
        self.rpc = BitcoinCoreRPC(
            config.rpc_url, cookie_file=cookie_file,
            rpc_user=os.environ.get("BITCOIN_RPC_USER"),
            rpc_password=os.environ.get("BITCOIN_RPC_PASSWORD"),
            timeout=config.rpc_timeout,
        )
        self.state_dir = Path(config.state_dir).expanduser()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.checkpoint_path = self.state_dir / "checkpoint.json"
        self.ledger = HashChainLedger(self.state_dir / "receipts.jsonl")
        self.stop_requested = False

    def _template(self) -> tuple[dict, str, bytes]:
        chain = self.rpc.call("getblockchaininfo")
        if chain.get("chain") != self.config.expected_chain:
            raise SoloMiningError("bitcoin_core_chain_mismatch")
        if chain.get("initialblockdownload") and not self.config.allow_initial_block_download:
            raise SoloMiningError("bitcoin_core_initial_block_download_in_progress")
        address = self.rpc.call("validateaddress", [self.config.payout_address])
        if not address or not address.get("isvalid") or not address.get("scriptPubKey"):
            raise SoloMiningError("payout_address_invalid_for_connected_network")
        template = self.rpc.call("getblocktemplate", [{"rules": ["segwit"], "capabilities": ["coinbasevalue"]}])
        required = ("height", "previousblockhash", "version", "bits", "curtime",
                    "coinbasevalue", "transactions")
        if any(key not in template for key in required):
            raise SoloMiningError("block_template_missing_required_field")
        if template.get("signet_challenge"):
            raise SoloMiningError("signet_block_solution_not_supported")
        nonce_range = str(template.get("noncerange", "00000000ffffffff")).lower()
        if nonce_range != "00000000ffffffff":
            raise SoloMiningError("bitcoin_core_noncerange_not_full_uint32")
        txids = [item.get("txid") for item in template["transactions"]]
        if any(not isinstance(txid, str) for txid in txids):
            raise SoloMiningError("block_template_transaction_txid_missing")
        template_id = hashlib.sha256(_canonical({
            "height": template["height"], "previousblockhash": template["previousblockhash"],
            "version": template["version"], "bits": template["bits"], "txids": txids,
        })).hexdigest()
        try:
            payout_script = bytes.fromhex(address["scriptPubKey"])
            compact_to_target(int(template["bits"], 16))
        except (ValueError, TypeError) as exc:
            raise SoloMiningError("block_template_encoding_invalid") from exc
        return template, template_id, payout_script

    def _cycle(self) -> dict:
        template, template_id, payout_script = self._template()
        state = read_checkpoint(self.checkpoint_path)
        if state.get("template_id") != template_id:
            state = {"template_id": template_id, "next_nonce": 0,
                     "extranonce": 0, "timestamp": int(template["curtime"])}
        # Use Bitcoin Core's adjusted/template time, not the local wall clock.
        timestamp = max(int(template["curtime"]), int(template.get("mintime", 0)),
                        int(state.get("timestamp", 0)))
        if timestamp >= int(template["curtime"]) + 7200:
            raise SoloMiningError("template_timestamp_exceeds_two_hour_future_bound")

        flags = bytes.fromhex(template.get("coinbaseaux", {}).get("flags", ""))
        commitment_hex = template.get("default_witness_commitment")
        commitment = bytes.fromhex(commitment_hex) if commitment_hex else None
        coinbase = build_coinbase(
            height=int(template["height"]), value_sats=int(template["coinbasevalue"]),
            payout_script=payout_script, extranonce=int(state["extranonce"]),
            flags=flags, witness_commitment_script=commitment,
        )
        txids = [coinbase.txid_internal[::-1].hex()] + [
            item["txid"] for item in template["transactions"]
        ]
        merkle_internal = merkle_root_internal(txids)
        target = compact_to_target(int(template["bits"], 16))
        start = int(state["next_nonce"])
        stop = min(start + self.config.max_attempts_per_cycle, UINT32_LIMIT)
        if start >= UINT32_LIMIT:
            state["next_nonce"] = 0
            state["extranonce"] = int(state["extranonce"]) + 1
            state["timestamp"] = timestamp + 1
            write_checkpoint(self.checkpoint_path, state)
            return {"status": "nonce_space_rolled", "height": template["height"]}

        header_zero = build_header(template, merkle_internal, timestamp, 0)
        result = scan_nonce_range(
            header_zero, target, start, stop, workers=self.config.workers,
            chunk_size=self.config.chunk_size, optimized=True, max_candidates=1,
        )
        if not result.candidates:
            state.update({"next_nonce": stop, "timestamp": timestamp})
            write_checkpoint(self.checkpoint_path, state)
            return {"status": "range_exhausted", "height": template["height"],
                    "attempts": result.attempts, "hashes_per_second": result.hashes_per_second,
                    "next_nonce": stop}

        candidate = result.candidates[0]
        if not verify_candidate(header_zero, candidate, target):
            raise SoloMiningError("candidate_independent_verification_failed")
        header = build_header(template, merkle_internal, timestamp, candidate.nonce)
        block = assemble_block(header, coinbase, template["transactions"])
        block_hash = double_sha256(header)[::-1].hex()
        response = self.rpc.call("submitblock", [block.hex()])
        accepted = response is None
        receipt = self.ledger.append({
            "event": "block_submission", "height": int(template["height"]),
            "previousblockhash": template["previousblockhash"],
            "block_hash": block_hash, "nonce": candidate.nonce,
            "digest_hex_internal": candidate.digest_hex,
            "target_hex": f"{target:064x}", "header_hex": header.hex(),
            "attempts_in_cycle": result.attempts,
            "hashes_per_second": result.hashes_per_second,
            "node_submitblock_result": response,
            "node_reported_accepted": accepted,
            "consensus_authority": "connected_bitcoin_core_node",
        })
        state.update({"next_nonce": candidate.nonce + 1, "timestamp": timestamp})
        write_checkpoint(self.checkpoint_path, state)
        return {"status": "accepted" if accepted else "rejected",
                "block_hash": block_hash, "height": template["height"],
                "node_result": response, "receipt_hash": receipt["record_hash"]}

    def run(self, *, once: bool = False, max_cycles: int = 0) -> int:
        cycles = 0
        supervisor = None
        if self.config.manage_bitcoind:
            from src.mining.bitcoin_core_node import BitcoinCoreNodeSupervisor
            supervisor = BitcoinCoreNodeSupervisor(self.config)
            supervisor.start()
        try:
            while not self.stop_requested:
                result = self._cycle()
                cycles += 1
                print(json.dumps(result, sort_keys=True), flush=True)
                if result["status"] in ("accepted", "rejected"):
                    # A found candidate ends this run; the node response is authoritative.
                    return 0 if result["status"] == "accepted" else 2
                if once or (max_cycles and cycles >= max_cycles):
                    return 0
            return 0
        finally:
            if supervisor is not None:
                supervisor.stop()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CRYPTIC Bitcoin Core solo miner (no pool)")
    parser.add_argument("--config", default="configs/bitcoin-core-solo.json")
    parser.add_argument("--once", action="store_true", help="perform one bounded scan cycle")
    parser.add_argument("--max-cycles", type=int, default=0, help="stop after N bounded cycles; 0 runs continuously")
    args = parser.parse_args(argv)
    if args.max_cycles < 0:
        parser.error("--max-cycles must be zero or positive")
    try:
        config = SoloConfig.load(args.config if Path(args.config).exists() else None)
        miner = BitcoinCoreSoloMiner(config)
        def stop(_signum, _frame):
            miner.stop_requested = True
        signal.signal(signal.SIGINT, stop)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, stop)
        return miner.run(once=args.once, max_cycles=args.max_cycles)
    except SoloMiningError as exc:
        print("CRYPTIC_SOLO_ERROR: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
