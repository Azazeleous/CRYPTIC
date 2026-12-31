"""ViaBTC Stratum V1 client for CRYPTIC SHA-256d mining.

Connects to ViaBTC BTC pool, subscribes/authorizes a worker, consumes
mining.notify jobs and mining.set_difficulty, builds the exact coinbase +
Merkle root + 80-byte header, scans 64 disjoint logical nonce lanes, and
submits qualifying shares with mining.submit.

This is a CPU reference worker using the repository's exact SHA256d scanner.
It submits pool shares, not arbitrary nonces. Pool acceptance is reported only
from the Stratum response. No account credentials are embedded in source.
"""
from __future__ import annotations

import argparse
import json
import os
import queue
import socket
import ssl
import struct
import threading
import time
from dataclasses import dataclass
from typing import Any

from .sha256d import scan_nonce_lanes, verify_candidate
from .viabtc_api import ViaBTCAPIClient, ViaBTCAPIError

DEFAULT_HOST = "btc.viabtc.io"
DEFAULT_PORT = 3333
DIFF1_TARGET = 0xFFFF << (8 * (0x1D - 3))
UINT32_LIMIT = 1 << 32


class StratumError(RuntimeError):
    pass


def dsha256(data: bytes) -> bytes:
    import hashlib
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def compact_size(value: int) -> bytes:
    if value < 0:
        raise ValueError("negative_compact_size")
    if value < 253:
        return bytes([value])
    if value <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", value)
    if value <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", value)
    if value <= 0xFFFFFFFFFFFFFFFF:
        return b"\xff" + struct.pack("<Q", value)
    raise ValueError("compact_size_overflow")


def _hex(value: str, field: str) -> bytes:
    try:
        return bytes.fromhex(value)
    except (TypeError, ValueError) as exc:
        raise StratumError(field + "_invalid_hex") from exc


def _word_swap_32(data: bytes) -> bytes:
    if len(data) % 4:
        raise StratumError("prevhash_length_not_word_aligned")
    return b"".join(data[i:i + 4][::-1] for i in range(0, len(data), 4))


def _merkle_root(coinbase_tx: bytes, branches: list[str]) -> bytes:
    root = dsha256(coinbase_tx)
    for branch_hex in branches:
        branch = _hex(branch_hex, "merkle_branch")
        if len(branch) != 32:
            raise StratumError("merkle_branch_not_32_bytes")
        root = dsha256(root + branch)
    return root


def build_header(
    *,
    version_hex: str,
    prevhash_hex: str,
    merkle_root_wire: bytes,
    ntime_hex: str,
    nbits_hex: str,
    nonce: int,
) -> bytes:
    version = _hex(version_hex, "version")
    prevhash = _word_swap_32(_hex(prevhash_hex, "prevhash"))
    ntime = _hex(ntime_hex, "ntime")
    nbits = _hex(nbits_hex, "nbits")
    if len(version) != 4 or len(prevhash) != 32 or len(merkle_root_wire) != 32:
        raise StratumError("header_version_prevhash_or_merkle_length_invalid")
    if len(ntime) != 4 or len(nbits) != 4 or not 0 <= nonce < UINT32_LIMIT:
        raise StratumError("header_time_bits_or_nonce_invalid")
    # Stratum fields version/ntime/nbits are presented as big-endian hex;
    # Bitcoin header serialization stores these uint32 values little-endian.
    header = (
        version[::-1] + prevhash + merkle_root_wire
        + ntime[::-1] + nbits[::-1] + struct.pack("<I", nonce)
    )
    if len(header) != 80:
        raise StratumError("serialized_header_not_80_bytes")
    return header


def build_coinbase(
    coinb1_hex: str,
    extranonce1_hex: str,
    extranonce2: bytes,
    coinb2_hex: str,
) -> bytes:
    coinb1 = _hex(coinb1_hex, "coinb1")
    extranonce1 = _hex(extranonce1_hex, "extranonce1")
    coinb2 = _hex(coinb2_hex, "coinb2")
    return coinb1 + extranonce1 + extranonce2 + coinb2


def share_target(difficulty: float) -> int:
    if difficulty <= 0:
        raise StratumError("pool_difficulty_must_be_positive")
    return min((1 << 256) - 1, int(DIFF1_TARGET / difficulty))


@dataclass(frozen=True)
class StratumJob:
    job_id: str
    prevhash: str
    coinb1: str
    coinb2: str
    merkle_branch: tuple[str, ...]
    version: str
    nbits: str
    ntime: str
    clean_jobs: bool


class ViaBTCStratumClient:
    def __init__(
        self,
        worker: str,
        password: str = "x",
        *,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        lanes: int = 64,
        workers: int = 1,
        window_size: int = 1_000_000,
        timeout: float = 30.0,
        use_tls: bool = False,
    ) -> None:
        if not worker or "." not in worker:
            raise ValueError("worker_must_be_ViaBTC_userID.workerID")
        if not 1 <= lanes <= 256 or workers < 1:
            raise ValueError("invalid_lane_or_worker_count")
        if not 1 <= window_size <= UINT32_LIMIT or timeout <= 0:
            raise ValueError("invalid_window_size_or_timeout")
        self.worker = worker
        self.password = password
        self.host = host
        self.port = port
        self.lanes = lanes
        self.workers = workers
        self.window_size = window_size
        self.timeout = timeout
        self.use_tls = use_tls
        self.sock: socket.socket | None = None
        self.reader = None
        self.send_lock = threading.Lock()
        self.incoming: queue.Queue[dict[str, Any] | BaseException] = queue.Queue()
        self.next_id = 1
        self.extranonce1 = ""
        self.extranonce2_size = 0
        self.difficulty = 1.0
        self.job: StratumJob | None = None
        self.stop_event = threading.Event()
        self.accepted = 0
        self.rejected = 0
        self.total_hashes = 0
        self.pending_submit_ids: set[int] = set()
        self.submit_results: queue.Queue[tuple[int, bool, Any]] = queue.Queue()

    def _send(self, payload: dict[str, Any]) -> None:
        if self.sock is None:
            raise StratumError("not_connected")
        data = (json.dumps(payload, separators=(",", ":")) + "\n").encode()
        with self.send_lock:
            self.sock.sendall(data)

    def _id(self) -> int:
        value = self.next_id
        self.next_id += 1
        return value

    def connect(self) -> None:
        raw = socket.create_connection((self.host, self.port), timeout=self.timeout)
        raw.settimeout(None)
        if self.use_tls:
            context = ssl.create_default_context()
            raw = context.wrap_socket(raw, server_hostname=self.host)
        self.sock = raw
        self.reader = raw.makefile("r", encoding="utf-8", newline="\n")
        thread = threading.Thread(target=self._read_loop, name="viabtc-stratum-reader", daemon=True)
        thread.start()

        subscribe_id = self._id()
        self._send({
            "id": subscribe_id,
            "method": "mining.subscribe",
            "params": ["CRYPTIC/1.0"],
        })
        response = self._wait_response(subscribe_id)
        result = response.get("result")
        if not isinstance(result, list) or len(result) < 3:
            raise StratumError("subscribe_response_missing_extranonce")
        self.extranonce1 = str(result[1])
        self.extranonce2_size = int(result[2])
        if not 1 <= self.extranonce2_size <= 16:
            raise StratumError("extranonce2_size_out_of_range")

        authorize_id = self._id()
        self._send({
            "id": authorize_id,
            "method": "mining.authorize",
            "params": [self.worker, self.password],
        })
        authorized = self._wait_response(authorize_id)
        if authorized.get("result") is not True:
            raise StratumError("ViaBTC_worker_authorization_rejected")
        print(json.dumps({
            "event": "authorized",
            "pool": f"{self.host}:{self.port}",
            "worker": self.worker,
            "extranonce1_bytes": len(_hex(self.extranonce1, "extranonce1")),
            "extranonce2_size": self.extranonce2_size,
            "lanes": self.lanes,
            "physical_workers": self.workers,
        }), flush=True)

    def _read_loop(self) -> None:
        try:
            assert self.reader is not None
            for line in self.reader:
                if self.stop_event.is_set():
                    break
                try:
                    message = json.loads(line)
                except json.JSONDecodeError:
                    self.incoming.put(StratumError("pool_sent_invalid_json"))
                    continue
                if isinstance(message, dict):
                    self.incoming.put(message)
        except BaseException as exc:
            if not self.stop_event.is_set():
                self.incoming.put(exc)

    def _wait_response(self, request_id: int) -> dict[str, Any]:
        deferred = []
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            try:
                item = self.incoming.get(timeout=max(0.01, deadline - time.monotonic()))
            except queue.Empty:
                break
            if isinstance(item, BaseException):
                raise StratumError("stratum_reader_failed") from item
            if item.get("id") == request_id:
                for queued in deferred:
                    self.incoming.put(queued)
                if item.get("error") is not None:
                    raise StratumError("pool_rpc_error_" + json.dumps(item["error"], separators=(",", ":")))
                return item
            deferred.append(item)
        for queued in deferred:
            self.incoming.put(queued)
        raise StratumError("stratum_response_timeout")

    def _handle_message(self, message: dict[str, Any]) -> None:
        method = message.get("method")
        params = message.get("params") or []
        if method == "mining.set_difficulty":
            self.difficulty = float(params[0])
            print(json.dumps({
                "event": "pool_difficulty",
                "difficulty": self.difficulty,
                "share_target": f"{share_target(self.difficulty):064x}",
            }), flush=True)
        elif method == "mining.set_extranonce":
            self.extranonce1 = str(params[0])
            self.extranonce2_size = int(params[1])
        elif method == "mining.notify":
            if len(params) != 9:
                raise StratumError("mining_notify_parameter_count_invalid")
            self.job = StratumJob(
                job_id=str(params[0]),
                prevhash=str(params[1]),
                coinb1=str(params[2]),
                coinb2=str(params[3]),
                merkle_branch=tuple(str(x) for x in params[4]),
                version=str(params[5]),
                nbits=str(params[6]),
                ntime=str(params[7]),
                clean_jobs=bool(params[8]),
            )
            print(json.dumps({
                "event": "job_received",
                "job_id": self.job.job_id,
                "clean_jobs": self.job.clean_jobs,
                "merkle_branches": len(self.job.merkle_branch),
                "difficulty": self.difficulty,
            }), flush=True)
        elif message.get("id") in self.pending_submit_ids:
            request_id = int(message["id"])
            accepted = message.get("result") is True and message.get("error") is None
            self.pending_submit_ids.discard(request_id)
            if accepted:
                self.accepted += 1
            else:
                self.rejected += 1
            self.submit_results.put((request_id, accepted, message.get("error")))
            print(json.dumps({
                "event": "share_accepted" if accepted else "share_rejected",
                "request_id": request_id,
                "accepted_total": self.accepted,
                "rejected_total": self.rejected,
                "error": message.get("error"),
            }), flush=True)

    def _drain_messages(self) -> None:
        while True:
            try:
                message = self.incoming.get_nowait()
            except queue.Empty:
                return
            if isinstance(message, BaseException):
                raise StratumError("stratum_connection_lost") from message
            self._handle_message(message)

    def _submit(self, job: StratumJob, extranonce2: bytes, ntime: str, nonce: int) -> None:
        request_id = self._id()
        self.pending_submit_ids.add(request_id)
        self._send({
            "id": request_id,
            "method": "mining.submit",
            "params": [
                self.worker,
                job.job_id,
                extranonce2.hex(),
                ntime,
                f"{nonce:08x}",
            ],
        })
        print(json.dumps({
            "event": "share_submitted",
            "job_id": job.job_id,
            "extranonce2": extranonce2.hex(),
            "ntime": ntime,
            "nonce": f"{nonce:08x}",
        }), flush=True)

    def run(self, *, max_hashes: int = 0, max_accepted_shares: int = 0) -> None:
        extranonce2_counter = 0
        nonce_cursor = 0
        current_job: StratumJob | None = None
        current_difficulty = self.difficulty
        while not self.stop_event.is_set():
            self._drain_messages()
            job = self.job
            if job is None:
                time.sleep(0.02)
                continue
            if job is not current_job:
                current_job = job
                nonce_cursor = 0
                extranonce2_counter = 0
            if current_difficulty != self.difficulty:
                current_difficulty = self.difficulty

            if extranonce2_counter >= (1 << (8 * self.extranonce2_size)):
                raise StratumError("extranonce2_space_exhausted")
            extranonce2 = extranonce2_counter.to_bytes(self.extranonce2_size, "big")
            coinbase = build_coinbase(job.coinb1, self.extranonce1, extranonce2, job.coinb2)
            merkle = _merkle_root(coinbase, list(job.merkle_branch))
            while nonce_cursor < UINT32_LIMIT and not self.stop_event.is_set():
                self._drain_messages()
                if self.job is not job:
                    break
                target = share_target(self.difficulty)
                right = min(nonce_cursor + self.window_size, UINT32_LIMIT)
                base_header = build_header(
                    version_hex=job.version,
                    prevhash_hex=job.prevhash,
                    merkle_root_wire=merkle,
                    ntime_hex=job.ntime,
                    nbits_hex=job.nbits,
                    nonce=0,
                )
                result = scan_nonce_lanes(
                    base_header, target, nonce_cursor, right,
                    lanes=self.lanes, workers=self.workers,
                    optimized=True, max_candidates=1,
                )
                self.total_hashes += result.attempts
                print(json.dumps({
                    "event": "work_window",
                    "job_id": job.job_id,
                    "nonce_start": nonce_cursor,
                    "nonce_stop": right,
                    "hashes": result.attempts,
                    "total_hashes": self.total_hashes,
                    "logical_lanes": self.lanes,
                    "physical_workers": result.workers,
                    "share_candidates": len(result.candidates),
                }), flush=True)
                if result.candidates:
                    candidate = result.candidates[0]
                    if not verify_candidate(base_header, candidate, target):
                        raise StratumError("independent_candidate_verification_failed")
                    self._submit(job, extranonce2, job.ntime, candidate.nonce)
                nonce_cursor = right
                if max_hashes and self.total_hashes >= max_hashes:
                    return
                if max_accepted_shares and self.accepted >= max_accepted_shares:
                    return
            if self.job is job and nonce_cursor >= UINT32_LIMIT:
                extranonce2_counter += 1
                nonce_cursor = 0
            # Difficulty is sampled for every work window; a pool update is
            # applied before the next nonce interval is hashed.
            self._drain_messages()
            current_difficulty = self.difficulty

    def close(self) -> None:
        self.stop_event.set()
        try:
            if self.sock is not None:
                self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            if self.reader is not None:
                self.reader.close()
        except OSError:
            pass
        try:
            if self.sock is not None:
                self.sock.close()
        except OSError:
            pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CRYPTIC ViaBTC BTC Stratum V1 miner")
    parser.add_argument("--host", default=os.getenv("VIABTC_HOST", DEFAULT_HOST))
    parser.add_argument("--port", type=int, default=int(os.getenv("VIABTC_PORT", str(DEFAULT_PORT))))
    parser.add_argument("--worker", default=os.getenv("VIABTC_WORKER"))
    parser.add_argument("--api-key", default=os.getenv("VIABTC_API_KEY"))
    parser.add_argument("--api-base-url", default=os.getenv("VIABTC_API_BASE_URL", "https://www.viabtc.net"))
    parser.add_argument("--api-timeout", type=float, default=10.0)
    parser.add_argument("--password", default=os.getenv("VIABTC_WORKER_PASSWORD", "x"))
    parser.add_argument("--lanes", type=int, default=64)
    parser.add_argument("--workers", type=int, default=max(1, min(8, os.cpu_count() or 1)))
    parser.add_argument("--window-size", type=int, default=1_000_000)
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--tls", action="store_true")
    parser.add_argument("--max-hashes", type=int, default=0)
    parser.add_argument("--max-accepted-shares", type=int, default=0)
    args = parser.parse_args(argv)
    if args.api_key:
        try:
            api = ViaBTCAPIClient(
                args.api_key, base_url=args.api_base_url, timeout=args.api_timeout
            )
            account_data = api.get_account()
            account = account_data.get("account", {})
            account_name = account.get("account") if isinstance(account, dict) else None
            pool_stats = api.get_hashrate("BTC")
            print(json.dumps({
                "event": "viabtc_api_authenticated",
                "account": account_name,
                "active_workers": pool_stats.get("active_workers"),
                "inactive_workers": pool_stats.get("unactive_workers"),
                "hashrate_10min": pool_stats.get("hashrate_10min"),
                "hashrate_1hour": pool_stats.get("hashrate_1hour"),
                "hashrate_24hour": pool_stats.get("hashrate_24hour"),
            }), flush=True)
            if not args.worker and account_name:
                args.worker = account_name + ".cryptic01"
        except ViaBTCAPIError as exc:
            print(json.dumps({
                "event": "viabtc_api_unavailable",
                "reason": str(exc),
                "hint": "Check the ViaBTC API IP whitelist and API key; Stratum still uses worker credentials.",
            }), flush=True)
    if not args.worker:
        parser.error("set VIABTC_WORKER=userID.workerID or pass --worker")
    client = ViaBTCStratumClient(
        args.worker, args.password,
        host=args.host, port=args.port, lanes=args.lanes,
        workers=args.workers, window_size=args.window_size,
        timeout=args.timeout, use_tls=args.tls,
    )
    try:
        client.connect()
        client.run(max_hashes=args.max_hashes, max_accepted_shares=args.max_accepted_shares)
        return 0
    except KeyboardInterrupt:
        print(json.dumps({"event": "interrupted"}), flush=True)
        return 130
    except (OSError, ValueError, StratumError) as exc:
        parser.exit(2, f"viabtc-miner: {exc}\n")
    finally:
        client.close()


if __name__ == "__main__":
    raise SystemExit(main())
