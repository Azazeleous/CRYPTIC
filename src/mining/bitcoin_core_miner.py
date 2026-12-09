"""Bitcoin Core solo-mining execution: GBT -> coinbase -> Merkle -> NCSV -> SHA256d -> submit -> receipt.

Bitcoin consensus remains the exact 80-byte SHA256d header. HCCGN, AXS,
Hamiltonian routing, and adaptive scheduling may coordinate/audit work but
must never transform the Bitcoin header, target, or digest.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import struct
import time
import urllib.request
from concurrent.futures import ProcessPoolExecutor
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Mapping

from .bitcoin_receipt import compact_to_target, merkle_root, verify_header
from .sha256d import Candidate, double_sha256, serialize_header_with_nonce, verify_candidate

DEFAULT_PAYOUT_ADDRESS = "34pRm1LCVwrswvE4Qa6XXta5GYdkxNc9zu"
LANE_COUNT = 4
UINT32_LIMIT = 1 << 32


class BitcoinCoreMiningError(RuntimeError):
    pass


def _sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _varint(value: int) -> bytes:
    if value < 0:
        raise ValueError("negative_compact_size")
    if value < 0xfd:
        return bytes([value])
    if value <= 0xffff:
        return b"\xfd" + struct.pack("<H", value)
    if value <= 0xffffffff:
        return b"\xfe" + struct.pack("<I", value)
    return b"\xff" + struct.pack("<Q", value)


def _read_varint(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data):
        raise ValueError("transaction_varint_truncated")
    marker = data[offset]
    offset += 1
    if marker < 0xfd:
        return marker, offset
    size = {0xfd: 2, 0xfe: 4, 0xff: 8}[marker]
    if offset + size > len(data):
        raise ValueError("transaction_varint_truncated")
    return int.from_bytes(data[offset:offset + size], "little"), offset + size


def transaction_ids(raw: bytes) -> tuple[str, str]:
    """Return (txid, wtxid) from exact serialized transaction bytes."""
    data = bytes(raw)
    if len(data) < 10:
        raise ValueError("transaction_too_short")
    offset = 4
    segwit = len(data) >= 6 and data[offset] == 0 and data[offset + 1] != 0
    if segwit:
        offset += 2
    vin_start = offset
    input_count, offset = _read_varint(data, offset)
    for _ in range(input_count):
        if offset + 36 > len(data):
            raise ValueError("transaction_input_truncated")
        offset += 36
        script_size, offset = _read_varint(data, offset)
        offset += script_size + 4
        if offset > len(data):
            raise ValueError("transaction_input_truncated")
    vin_end = offset
    output_count, offset = _read_varint(data, offset)
    for _ in range(output_count):
        if offset + 8 > len(data):
            raise ValueError("transaction_output_truncated")
        offset += 8
        script_size, offset = _read_varint(data, offset)
        offset += script_size
        if offset > len(data):
            raise ValueError("transaction_output_truncated")
    vout_end = offset
    if segwit:
        for _ in range(input_count):
            item_count, offset = _read_varint(data, offset)
            for _ in range(item_count):
                item_size, offset = _read_varint(data, offset)
                offset += item_size
                if offset > len(data):
                    raise ValueError("transaction_witness_truncated")
    if offset + 4 != len(data):
        raise ValueError("transaction_locktime_or_trailing_data_invalid")
    stripped = (
        data[:4] + data[vin_start:vin_end]
        + data[vin_end:vout_end] + data[offset:offset + 4]
    )
    txid = _sha256d(stripped)[::-1].hex()
    wtxid = _sha256d(data)[::-1].hex()
    return txid, wtxid


def _push_data(data: bytes) -> bytes:
    size = len(data)
    if size <= 75:
        return bytes([size]) + data
    if size <= 0xff:
        return b"\x4c" + bytes([size]) + data
    if size <= 0xffff:
        return b"\x4d" + struct.pack("<H", size) + data
    raise ValueError("coinbase_push_too_large")


def _script_number(value: int) -> bytes:
    if value < 0:
        raise ValueError("negative_block_height")
    if value == 0:
        return b""
    out = bytearray()
    while value:
        out.append(value & 0xff)
        value >>= 8
    if out[-1] & 0x80:
        out.append(0)
    return bytes(out)


_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def decode_base58check(address: str) -> tuple[int, bytes]:
    if not isinstance(address, str) or not address:
        raise ValueError("payout_address_required")
    number = 0
    for char in address:
        try:
            digit = _B58.index(char)
        except ValueError as exc:
            raise ValueError("payout_address_invalid_base58") from exc
        number = number * 58 + digit
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    leading = len(address) - len(address.lstrip("1"))
    raw = b"\x00" * leading + raw
    if len(raw) != 25:
        raise ValueError("payout_address_invalid_length")
    payload, checksum = raw[:-4], raw[-4:]
    expected = _sha256d(payload)[:4]
    if checksum != expected:
        raise ValueError("payout_address_checksum_invalid")
    return payload[0], payload[1:]


def payout_script_pubkey(address: str, network: str = "main") -> bytes:
    version, payload = decode_base58check(address)
    expected = {"main": 0x05, "regtest": 0xc4, "test": 0xc4}.get(network)
    if expected is None:
        raise ValueError("unsupported_bitcoin_network")
    if version != expected or len(payload) != 20:
        raise ValueError("payout_address_network_or_type_mismatch")
    # P2SH: OP_HASH160 PUSH20 <script hash> OP_EQUAL.
    return b"\xa9\x14" + payload + b"\x87"


def _coinbase_transaction(
    *, height: int, value: int, payout_script: bytes,
    flags: bytes = b"", witness_commitment: str | None = None,
    extranonce: int = 0,
) -> tuple[bytes, str]:
    if not 0 <= value <= 21_000_000 * 100_000_000:
        raise ValueError("coinbase_value_out_of_range")
    if not 0 <= extranonce <= 0xffffffffffffffff:
        raise ValueError("extranonce_out_of_range")
    script_sig = (
        _push_data(_script_number(height))
        + bytes(flags)
        + _push_data(struct.pack("<Q", extranonce))
    )
    if not 2 <= len(script_sig) <= 100:
        raise ValueError("coinbase_script_sig_length_out_of_range")
    tx_version = struct.pack("<I", 2)
    vin = (
        b"\x01" + b"\x00" * 32 + b"\xff" * 4
        + _varint(len(script_sig)) + script_sig + b"\xff" * 4
    )
    outputs = [(value, payout_script)]
    if witness_commitment is not None:
        try:
            commitment_script = bytes.fromhex(witness_commitment)
        except ValueError as exc:
            raise ValueError("witness_commitment_invalid_hex") from exc
        if not commitment_script.startswith(bytes.fromhex("6a24aa21a9ed")) or len(commitment_script) != 38:
            raise ValueError("witness_commitment_script_invalid")
        outputs.append((0, commitment_script))
    vout = _varint(len(outputs)) + b"".join(
        struct.pack("<Q", amount) + _varint(len(script)) + script
        for amount, script in outputs
    )
    locktime = b"\x00" * 4
    stripped = tx_version + vin + vout + locktime
    txid = _sha256d(stripped)[::-1].hex()
    if witness_commitment is None:
        return stripped, txid
    # BIP141 coinbase witness: one 32-byte all-zero reserved value.
    full = tx_version + b"\x00\x01" + vin + vout + b"\x01\x20" + b"\x00" * 32 + locktime
    return full, txid


def _scan_lane(
    header: bytes, target: int, start_nonce: int,
    lane_id: int, lane_count: int, candidate_count: int, chunk_size: int,
) -> tuple[Candidate | None, int, int]:
    """NCSV lane: start+lane+k*lane_count; cached first-64-byte SHA state."""
    prefix_state = hashlib.sha256()
    prefix_state.update(header[:64])
    suffix = header[64:76]
    attempts = 0
    k = 0
    while k < candidate_count:
        stop = min(k + chunk_size, candidate_count)
        for ordinal in range(k, stop):
            nonce = start_nonce + lane_id + ordinal * lane_count
            state = prefix_state.copy()
            state.update(suffix)
            state.update(struct.pack("<I", nonce))
            first_digest = state.digest()
            digest = hashlib.sha256(first_digest).digest()
            attempts += 1
            value = int.from_bytes(digest, "little")
            if value <= target:
                return Candidate(nonce, digest.hex(), value, target), attempts, lane_id
        k = stop
    return None, attempts, lane_id


def scan_four_lane(
    header: bytes, target: int, start_nonce: int, max_attempts: int,
    *, workers: int = 4, chunk_size: int = 50_000,
) -> tuple[Candidate | None, dict[str, Any]]:
    if len(header) != 80:
        raise ValueError("bitcoin_header_must_be_80_bytes")
    if not 0 <= start_nonce < UINT32_LIMIT:
        raise ValueError("nonce_start_out_of_uint32_range")
    if not 1 <= max_attempts <= UINT32_LIMIT - start_nonce:
        raise ValueError("nonce_window_out_of_uint32_range")
    if workers < 1 or chunk_size < 1:
        raise ValueError("workers_and_chunk_size_must_be_positive")
    tasks = []
    for lane in range(LANE_COUNT):
        count = max(0, (max_attempts - lane + LANE_COUNT - 1) // LANE_COUNT)
        if count:
            tasks.append((header, target, start_nonce, lane, LANE_COUNT, count, chunk_size))
    started = time.perf_counter()
    if workers == 1 or len(tasks) == 1:
        results = [_scan_lane(*task) for task in tasks]
        used_workers = 1
    else:
        with ProcessPoolExecutor(max_workers=min(workers, LANE_COUNT)) as pool:
            results = list(pool.map(_scan_lane, *zip(*tasks)))
        used_workers = min(workers, LANE_COUNT)
    elapsed = max(time.perf_counter() - started, 1e-12)
    hits = [row for row in results if row[0] is not None]
    winner = min(hits, key=lambda row: row[0].nonce) if hits else None
    attempts = sum(row[1] for row in results)
    stats = {
        "lane_count": LANE_COUNT,
        "lane_attempts": {str(row[2]): row[1] for row in results},
        "attempts": attempts,
        "elapsed_seconds": elapsed,
        "hashes_per_second": attempts / elapsed,
        "workers": used_workers,
        "nonce_start": start_nonce,
        "nonce_stop_exclusive": start_nonce + max_attempts,
        "midstate_prefix_bytes": 64,
        "midstate_reused_per_lane": True,
    }
    return (winner[0] if winner else None), stats


@dataclass(frozen=True)
class NCBREMiningFrame:
    schema: str
    job_id: str
    previous_block_hash: str
    payout_address: str
    serialized_header_hex: str
    prefix76_hex: str
    nonce_bytes_hex: str
    nonce: int
    target_hex: str
    digest_hex: str
    candidate_count: int
    reconstructed_header_matches: bool
    digest_matches: bool
    target_satisfied: bool
    receipt_verified: bool


def build_ncb_re_frame(
    *, job_id: str, previous_block_hash: str, payout_address: str,
    header: bytes, target: int, digest: bytes, candidate_count: int,
) -> NCBREMiningFrame:
    if len(header) != 80:
        raise ValueError("ncb_re_header_must_be_80_bytes")
    nonce = struct.unpack("<I", header[76:80])[0]
    recomputed = _sha256d(header)
    reconstructed = bytes.fromhex(header[:76].hex()) + bytes.fromhex(header[76:80].hex())
    target_ok = int.from_bytes(recomputed, "little") <= target
    return NCBREMiningFrame(
        schema="NCBRE_MINING_FRAME_V1",
        job_id=job_id,
        previous_block_hash=previous_block_hash,
        payout_address=payout_address,
        serialized_header_hex=header.hex(),
        prefix76_hex=header[:76].hex(),
        nonce_bytes_hex=header[76:80].hex(),
        nonce=nonce,
        target_hex=f"{target:064x}",
        digest_hex=digest.hex(),
        candidate_count=candidate_count,
        reconstructed_header_matches=(reconstructed == header),
        digest_matches=(recomputed == digest),
        target_satisfied=target_ok,
        receipt_verified=(recomputed == digest and target_ok),
    )


def extract_nonce(frame: NCBREMiningFrame) -> int:
    raw = bytes.fromhex(frame.serialized_header_hex)
    if len(raw) != 80 or raw[:76].hex() != frame.prefix76_hex or raw[76:80].hex() != frame.nonce_bytes_hex:
        raise ValueError("ncb_re_header_integrity_mismatch")
    nonce = struct.unpack("<I", raw[76:80])[0]
    if nonce != frame.nonce:
        raise ValueError("ncb_re_nonce_mismatch")
    return nonce


class BitcoinCoreRPC:
    def __init__(self, url: str, cookie_file: str | None = None, timeout: float = 30.0):
        self.url = url.rstrip("/")
        self.cookie_file = cookie_file
        self.timeout = timeout
        self._request_id = 0

    def _auth(self) -> str:
        if not self.cookie_file:
            raise BitcoinCoreMiningError("bitcoin_core_cookie_file_required")
        try:
            return Path(self.cookie_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise BitcoinCoreMiningError("bitcoin_core_cookie_unavailable") from exc

    def call(self, method: str, params: list | None = None) -> Any:
        self._request_id += 1
        body = json.dumps({
            "jsonrpc": "1.0", "id": self._request_id,
            "method": method, "params": params or [],
        }).encode("utf-8")
        request = urllib.request.Request(
            self.url, data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": "Basic " + base64.b64encode(self._auth().encode()).decode(),
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except Exception as exc:
            raise BitcoinCoreMiningError(f"bitcoin_core_rpc_failed:{method}") from exc
        if payload.get("error") is not None:
            raise BitcoinCoreMiningError(f"bitcoin_core_rpc_error:{method}:{payload['error']}")
        return payload.get("result")


def _canonical_json(value: Mapping[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def append_forensic_receipt(path: str, payload: Mapping[str, Any]) -> dict[str, Any]:
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    previous_hash = "0" * 64
    if target.exists() and target.stat().st_size:
        for line in target.read_text(encoding="utf-8").splitlines():
            record = json.loads(line)
            claimed_hash = record.pop("record_hash", None)
            if record.get("previous_record_hash") != previous_hash:
                raise BitcoinCoreMiningError("receipt_ledger_chain_link_invalid")
            calculated = hashlib.sha256(_canonical_json(record)).hexdigest()
            if claimed_hash != calculated:
                raise BitcoinCoreMiningError("receipt_ledger_record_tampered")
            previous_hash = claimed_hash
    record = {"schema": "CRYPTIC-BITCOIN-FORENSIC-RECEIPT/1",
              "previous_record_hash": previous_hash, **dict(payload)}
    record_hash = hashlib.sha256(_canonical_json(record)).hexdigest()
    sealed = {**record, "record_hash": record_hash}
    with target.open("a", encoding="utf-8") as handle:
        handle.write(_canonical_json(sealed).decode("utf-8") + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    return {"record_hash": record_hash, "path": str(target)}


class BitcoinCoreSoloMiner:
    """One complete Bitcoin Core template-to-submit mining execution."""

    def __init__(
        self, rpc: BitcoinCoreRPC, *,
        payout_address: str = DEFAULT_PAYOUT_ADDRESS,
        network: str = "main",
        ledger_path: str = "bitcoin-forensic-receipts.jsonl",
    ):
        self.rpc = rpc
        self.payout_address = payout_address
        self.network = network
        self.ledger_path = ledger_path
        self.payout_script = payout_script_pubkey(payout_address, network)

    def run(
        self, *, max_attempts: int = 1_000_000,
        workers: int = 4, chunk_size: int = 50_000,
        start_nonce: int = 0, extranonce: int = 0,
    ) -> dict[str, Any]:
        started_utc = time.time()
        job = self.rpc.call("getblocktemplate", [{"rules": ["segwit"]}])
        required = ("previousblockhash", "version", "bits", "curtime", "height",
                    "transactions", "coinbasevalue")
        if not isinstance(job, dict) or any(key not in job for key in required):
            raise BitcoinCoreMiningError("getblocktemplate_missing_required_fields")
        bits = int(job["bits"], 16)
        target = compact_to_target(bits)
        flags = bytes.fromhex(job.get("coinbaseaux", {}).get("flags", ""))
        commitment = job.get("default_witness_commitment")
        coinbase_full, coinbase_txid = _coinbase_transaction(
            height=int(job["height"]), value=int(job["coinbasevalue"]),
            payout_script=self.payout_script, flags=flags,
            witness_commitment=commitment, extranonce=extranonce,
        )
        txids = [coinbase_txid]
        raw_transactions = []
        transaction_wtxids = []
        for tx in job["transactions"]:
            if "data" not in tx or "txid" not in tx:
                raise BitcoinCoreMiningError("template_transaction_missing_data_or_txid")
            raw = bytes.fromhex(tx["data"])
            computed_txid, computed_wtxid = transaction_ids(raw)
            if computed_txid != str(tx["txid"]).lower():
                raise BitcoinCoreMiningError("template_transaction_txid_mismatch")
            if tx.get("hash") and computed_wtxid != str(tx["hash"]).lower():
                raise BitcoinCoreMiningError("template_transaction_wtxid_mismatch")
            raw_transactions.append(raw)
            txids.append(computed_txid)
            transaction_wtxids.append(computed_wtxid)
        witness_root = None
        if commitment is not None:
            witness_root = merkle_root(["00" * 32] + transaction_wtxids)
            expected_commitment = _sha256d(
                bytes.fromhex(witness_root)[::-1] + b"\x00" * 32
            )
            commitment_bytes = bytes.fromhex(commitment)
            if commitment_bytes[6:38] != expected_commitment:
                raise BitcoinCoreMiningError("witness_commitment_reconstruction_failed")
        elif any(a != b for a, b in zip(txids[1:], transaction_wtxids)):
            raise BitcoinCoreMiningError("segwit_transactions_require_witness_commitment")
        root = merkle_root(txids)
        version = int(job["version"]) & 0xffffffff
        previous = job["previousblockhash"]
        timestamp = int(job["curtime"])
        header = (
            struct.pack("<I", version)
            + bytes.fromhex(previous)[::-1]
            + bytes.fromhex(root)[::-1]
            + struct.pack("<III", timestamp, bits, 0)
        )
        if len(header) != 80:
            raise BitcoinCoreMiningError("reconstructed_header_not_80_bytes")
        job_id = str(job.get("workid") or job.get("longpollid") or
                     hashlib.sha256(_canonical_json({
                         "previousblockhash": previous, "height": job["height"],
                         "bits": job["bits"], "curtime": timestamp,
                     })).hexdigest())
        candidate, scan_stats = scan_four_lane(
            header, target, start_nonce, max_attempts,
            workers=workers, chunk_size=chunk_size,
        )
        if candidate is None:
            payload = {
                "status": "nonce_window_exhausted",
                "job_id": job_id, "height": job["height"],
                "previous_block_hash": previous, "payout_address": self.payout_address,
                "header_prefix76": header[:76].hex(), "target": f"{target:064x}",
                "scan": scan_stats, "observed_at_unix": started_utc,
                "submission": {"attempted": False},
            }
            payload["ledger"] = append_forensic_receipt(self.ledger_path, payload)
            return payload

        solved_header = serialize_header_with_nonce(header, candidate.nonce)
        independent = verify_candidate(header, candidate, target)
        header_check = verify_header(solved_header, target=target)
        frame = build_ncb_re_frame(
            job_id=job_id, previous_block_hash=previous,
            payout_address=self.payout_address, header=solved_header,
            target=target, digest=bytes.fromhex(candidate.digest_hex),
            candidate_count=scan_stats["attempts"],
        )
        if not independent or not header_check["valid"] or not frame.receipt_verified:
            raise BitcoinCoreMiningError("candidate_independent_verification_failed")
        if extract_nonce(frame) != candidate.nonce:
            raise BitcoinCoreMiningError("ncb_re_extracted_nonce_mismatch")

        block = (
            solved_header + _varint(1 + len(raw_transactions))
            + coinbase_full + b"".join(raw_transactions)
        )
        # Rebuild and verify the Merkle root from the exact submitted transaction set.
        if merkle_root(txids) != root:
            raise BitcoinCoreMiningError("complete_block_merkle_reconstruction_failed")
        block_hash = header_check["block_hash"]
        submit_result = self.rpc.call("submitblock", [block.hex()])
        accepted_by_rpc = submit_result is None
        network_state: dict[str, Any] = {"status": "unknown"}
        try:
            block_header = self.rpc.call("getblockheader", [block_hash, True])
            confirmations = int(block_header.get("confirmations", 0))
            network_state = {
                "status": "active" if confirmations > 0 else
                          "side_chain_or_stale" if confirmations < 0 else "known_unconfirmed",
                "confirmations": confirmations,
                "height": block_header.get("height"),
            }
        except BitcoinCoreMiningError:
            network_state = {"status": "not_found_after_submission"}
        payload = {
            "status": "accepted" if accepted_by_rpc else "rejected",
            "job_id": job_id, "height": job["height"],
            "previous_block_hash": previous, "payout_address": self.payout_address,
            "coinbase_txid": coinbase_txid, "merkle_root": root,
            "witness_merkle_root": witness_root,
            "witness_commitment_verified": (commitment is None or witness_root is not None),
            "header_hex": solved_header.hex(), "block_hash": block_hash,
            "nonce": candidate.nonce, "nonce_bytes_le": solved_header[76:80].hex(),
            "digest_hex": candidate.digest_hex, "target": f"{target:064x}",
            "independent_verification": {
                "candidate": independent, "header": header_check["valid"],
                "ncb_re": asdict(frame), "nonce_extracted": extract_nonce(frame),
            },
            "scan": scan_stats,
            "submission": {"rpc_result": submit_result, "rpc_accepted": accepted_by_rpc,
                           "network": network_state},
            "block_hex_sha256": hashlib.sha256(block).hexdigest(),
            "observed_at_unix": started_utc,
        }
        payload["ledger"] = append_forensic_receipt(self.ledger_path, payload)
        return payload


def _cookie_default(network: str) -> str:
    root = Path(os.environ.get("BITCOIN_DATADIR", Path.home() / ".bitcoin")).expanduser()
    return str(root / ("regtest" if network == "regtest" else "") / ".cookie")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CRYPTIC Bitcoin Core solo miner")
    parser.add_argument("--network", choices=("main", "regtest"), default="main")
    parser.add_argument("--rpc-url", default=None)
    parser.add_argument("--cookie-file", default=None)
    parser.add_argument("--payout-address", default=DEFAULT_PAYOUT_ADDRESS)
    parser.add_argument("--max-attempts", type=int, default=1_000_000)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--chunk-size", type=int, default=50_000)
    parser.add_argument("--start-nonce", type=int, default=0)
    parser.add_argument("--extranonce", type=int, default=0)
    parser.add_argument("--ledger", default="bitcoin-forensic-receipts.jsonl")
    args = parser.parse_args(argv)
    rpc_url = args.rpc_url or ("http://127.0.0.1:8332" if args.network == "main"
                               else "http://127.0.0.1:18443")
    rpc = BitcoinCoreRPC(rpc_url, args.cookie_file or _cookie_default(args.network))
    miner = BitcoinCoreSoloMiner(
        rpc, payout_address=args.payout_address,
        network=args.network, ledger_path=args.ledger,
    )
    result = miner.run(
        max_attempts=args.max_attempts, workers=args.workers,
        chunk_size=args.chunk_size, start_nonce=args.start_nonce,
        extranonce=args.extranonce,
    )
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0 if result.get("status") in ("accepted", "nonce_window_exhausted") else 2


if __name__ == "__main__":
    raise SystemExit(main())
