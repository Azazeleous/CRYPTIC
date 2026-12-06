"""Fault-aware multi-process coordinator for bounded SHA-256d nonce ranges.

A finite half-open nonce interval is partitioned into disjoint ranges. Each
range is executed by independent OS processes, with optional replica agreement.
The parent independently verifies every reported candidate before accepting
the aggregate receipt.

This is software fault detection, not physical hardware immunity. Processes may
share the same CPU, memory, power supply, and common-mode software defects.
"""
from __future__ import annotations

from collections import Counter
from concurrent.futures import ProcessPoolExecutor, as_completed
from datetime import datetime, timezone
import hashlib
import json
import multiprocessing
import os
import time
import uuid
from typing import Any, Callable, Mapping

from src.mining.sha256d import (
    HEADER_SIZE,
    UINT32_LIMIT,
    verify_candidate as verify_sha256d_candidate,
)
from src.mining.sha256d_audit import audit_sha256d_end_of_block_bitflips
from src.mining.thermal_governor import PowerSample, ThermalGovernor
from src.mining.unified_engine import (
    HARD_MAX_ATTEMPTS,
    MiningEngineError,
    PROFILE_SHA256D_80,
    UnifiedMiningEngine,
)


def partition_nonce_range(
    start_nonce: int,
    stop_nonce: int,
    partitions: int,
) -> tuple[tuple[int, int], ...]:
    """Return balanced, contiguous, non-overlapping half-open intervals."""
    if isinstance(start_nonce, bool) or not isinstance(start_nonce, int):
        raise MiningEngineError("nonce_start_must_be_integer")
    if isinstance(stop_nonce, bool) or not isinstance(stop_nonce, int):
        raise MiningEngineError("nonce_stop_must_be_integer")
    if not 0 <= start_nonce < stop_nonce <= UINT32_LIMIT:
        raise MiningEngineError("nonce_range_invalid")
    if isinstance(partitions, bool) or not isinstance(partitions, int) or partitions < 1:
        raise MiningEngineError("partition_count_invalid")

    count = stop_nonce - start_nonce
    partition_count = min(partitions, count)
    base_width, remainder = divmod(count, partition_count)
    result: list[tuple[int, int]] = []
    cursor = start_nonce

    for index in range(partition_count):
        width = base_width + (1 if index < remainder else 0)
        right = cursor + width
        result.append((cursor, right))
        cursor = right

    if cursor != stop_nonce:
        raise AssertionError("nonce_partition_coverage_failed")
    return tuple(result)


def _scan_partition_worker(
    header: bytes,
    target: int,
    start_nonce: int,
    stop_nonce: int,
    chunk_size: int,
) -> dict[str, Any]:
    """Spawn-safe worker entry point; one process owns one bounded range."""
    receipt = UnifiedMiningEngine().mine(
        PROFILE_SHA256D_80,
        header=header,
        target=target,
        start_nonce=start_nonce,
        max_attempts=stop_nonce - start_nonce,
        workers=1,
        chunk_size=chunk_size,
    )
    result = receipt.to_dict()
    result["worker_pid"] = os.getpid()
    return result


def _replica_signature(receipt: Mapping[str, Any]) -> tuple[Any, ...]:
    candidate = receipt.get("candidate")
    metrics = receipt.get("metrics") or {}
    candidate_signature = None

    if candidate is not None:
        candidate_signature = (
            candidate.get("nonce"),
            candidate.get("digest_hex"),
            candidate.get("hash_value"),
            candidate.get("target"),
        )

    return (
        receipt.get("profile_id"),
        receipt.get("status"),
        receipt.get("verified"),
        receipt.get("attempts"),
        tuple(metrics.get("nonce_range") or ()),
        candidate_signature,
    )


def _select_replica_consensus(
    receipts: list[dict[str, Any]],
) -> tuple[dict[str, Any], int, str]:
    """Require unanimity for 1-2 replicas and a strict majority for 3."""
    if not receipts:
        raise MiningEngineError("partition_has_no_replica_receipts")

    counts = Counter(_replica_signature(item) for item in receipts)
    signature, votes = counts.most_common(1)[0]
    required_votes = 1 if len(receipts) == 1 else 2

    if votes < required_votes:
        raise MiningEngineError("replica_consensus_failed")

    winner = next(
        item for item in receipts if _replica_signature(item) == signature
    )
    if len(receipts) == 1:
        mode = "single"
    elif votes == len(receipts):
        mode = "unanimous"
    else:
        mode = f"majority_{votes}_of_{len(receipts)}"

    return winner, votes, mode


class MultiEngineMiningCoordinator:
    """Parallel SHA-256d range coordinator with replica consensus.

    replicas=1 is throughput mode.
    replicas=2 requires exact agreement and fails closed on disagreement.
    replicas=3 requires a 2-of-3 majority and tolerates one dissenting result.
    """

    def __init__(
        self,
        *,
        engine_count: int | None = None,
        replicas: int = 2,
        max_processes: int | None = None,
        chunk_size: int = 50_000,
        ledger_append: Callable[
            [str, Mapping[str, Any]], Mapping[str, Any]
        ] | None = None,
        power_sample_provider: Callable[[], PowerSample] | None = None,
        max_power_watts: float | None = None,
        max_sample_age_seconds: float = 2.0,
    ) -> None:
        cpu_count = max(1, os.cpu_count() or 1)
        if engine_count is None:
            engine_count = min(4, cpu_count)
        if (
            isinstance(engine_count, bool)
            or not isinstance(engine_count, int)
            or engine_count < 1
        ):
            raise MiningEngineError("engine_count_invalid")
        if isinstance(replicas, bool) or not isinstance(replicas, int) or replicas not in (1, 2, 3):
            raise MiningEngineError("replicas_must_be_1_2_or_3")
        if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size < 1:
            raise MiningEngineError("chunk_size_invalid")
        if max_processes is None:
            max_processes = cpu_count
        if isinstance(max_processes, bool) or not isinstance(max_processes, int) or max_processes < 1:
            raise MiningEngineError("max_processes_invalid")
        if ledger_append is not None and not callable(ledger_append):
            raise MiningEngineError("ledger_append_must_be_callable")
        if (power_sample_provider is None) != (max_power_watts is None):
            raise MiningEngineError(
                "power_provider_and_ceiling_must_be_configured_together"
            )
        if power_sample_provider is not None and not callable(power_sample_provider):
            raise MiningEngineError("power_sample_provider_must_be_callable")

        self.engine_count = engine_count
        self.replicas = replicas
        self.max_processes = min(max_processes, cpu_count)
        self.chunk_size = chunk_size
        self.ledger_append = ledger_append
        self.power_sample_provider = power_sample_provider
        self.governor = (
            ThermalGovernor(
                max_power_watts,
                max_sample_age_seconds=max_sample_age_seconds,
            )
            if max_power_watts is not None
            else None
        )

    def _admit_power(self) -> dict[str, Any] | None:
        if self.governor is None or self.power_sample_provider is None:
            return None

        try:
            decision = self.governor.evaluate(self.power_sample_provider())
        except Exception as exc:
            raise MiningEngineError(
                "thermal_power_sample_unavailable_or_invalid"
            ) from exc

        evidence = decision.to_dict()
        if not decision.admitted:
            if self.ledger_append is not None:
                try:
                    committed = self.ledger_append(
                        "mining.admission_denied",
                        {
                            "schema": "CRYPTIC-MINING-ADMISSION/1",
                            "profile_id": PROFILE_SHA256D_80,
                            "decision": evidence,
                        },
                    )
                except Exception as exc:
                    raise MiningEngineError(
                        "thermal_denial_ledger_commit_failed"
                    ) from exc
                if (
                    not isinstance(committed, Mapping)
                    or not isinstance(committed.get("record_hash"), str)
                    or len(committed["record_hash"]) != 64
                ):
                    raise MiningEngineError(
                        "thermal_denial_receipt_unconfirmed"
                    )
            raise MiningEngineError(
                f"thermal_admission_denied:{decision.reason}"
            )

        return evidence

    def _commit(self, receipt: dict[str, Any]) -> dict[str, Any]:
        if self.ledger_append is None:
            return receipt

        payload = {
            "schema": "CRYPTIC-MULTI-ENGINE-LEDGER-EVENT/1",
            "request_fingerprint": receipt["request_fingerprint"],
            "receipt": receipt,
        }
        try:
            committed = self.ledger_append(
                "mining.multi_engine_receipt", payload
            )
        except Exception as exc:
            raise MiningEngineError(
                "multi_engine_ledger_commit_failed"
            ) from exc

        if (
            not isinstance(committed, Mapping)
            or not isinstance(committed.get("record_hash"), str)
            or len(committed["record_hash"]) != 64
        ):
            raise MiningEngineError(
                "multi_engine_ledger_commit_unconfirmed"
            )

        receipt["ledger"] = {
            "provider": "configured_append_only_ledger",
            "persistence_status": "committed",
            "sequence": committed.get("sequence"),
            "record_hash": committed["record_hash"],
        }
        return receipt

    def mine_sha256d(
        self,
        *,
        header: bytes,
        target: int,
        start_nonce: int,
        max_attempts: int,
    ) -> dict[str, Any]:
        """Mine one bounded 80-byte SHA-256d window across process engines."""
        if not isinstance(header, bytes) or len(header) != HEADER_SIZE:
            raise MiningEngineError("sha256d_header_must_be_80_bytes")
        if (
            isinstance(target, bool)
            or not isinstance(target, int)
            or not 0 <= target < (1 << 256)
        ):
            raise MiningEngineError("sha256d_target_invalid")
        if (
            isinstance(start_nonce, bool)
            or not isinstance(start_nonce, int)
            or start_nonce < 0
        ):
            raise MiningEngineError("nonce_start_invalid")
        if (
            isinstance(max_attempts, bool)
            or not isinstance(max_attempts, int)
            or not 1 <= max_attempts <= HARD_MAX_ATTEMPTS
        ):
            raise MiningEngineError("max_attempts_out_of_bounds")

        stop_nonce = start_nonce + max_attempts
        if stop_nonce > UINT32_LIMIT:
            raise MiningEngineError("sha256d_nonce_range_overflow")

        admission = self._admit_power()
        partitions = partition_nonce_range(
            start_nonce,
            stop_nonce,
            min(self.engine_count, max_attempts),
        )
        correlation_id = str(uuid.uuid4())
        request = {
            "profile_id": PROFILE_SHA256D_80,
            "header_hex": header.hex(),
            "target_hex": f"{target:064x}",
            "start_nonce": start_nonce,
            "stop_nonce_exclusive": stop_nonce,
            "engine_count": len(partitions),
            "replicas": self.replicas,
            "chunk_size": self.chunk_size,
        }
        fingerprint = hashlib.sha256(
            json.dumps(
                request,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8")
        ).hexdigest()

        started = time.perf_counter()
        jobs: dict[Any, tuple[int, int]] = {}
        results: dict[int, list[dict[str, Any]]] = {
            index: [] for index in range(len(partitions))
        }
        process_count = min(
            len(partitions) * self.replicas,
            self.max_processes,
        )

        try:
            context = multiprocessing.get_context("spawn")
            with ProcessPoolExecutor(
                max_workers=process_count,
                mp_context=context,
            ) as pool:
                for partition_id, (left, right) in enumerate(partitions):
                    for replica_id in range(self.replicas):
                        future = pool.submit(
                            _scan_partition_worker,
                            header,
                            target,
                            left,
                            right,
                            self.chunk_size,
                        )
                        jobs[future] = (partition_id, replica_id)

                for future in as_completed(jobs):
                    partition_id, replica_id = jobs[future]
                    worker_receipt = future.result()
                    worker_receipt["replica_id"] = replica_id
                    results[partition_id].append(worker_receipt)

        except Exception as exc:
            for future in jobs:
                future.cancel()
            if self.ledger_append is not None:
                failure = {
                    "schema": "CRYPTIC-MULTI-ENGINE-FAILURE/1",
                    "correlation_id": correlation_id,
                    "request_fingerprint": fingerprint,
                    "reason": "worker_process_failed",
                    "completed_replicas": sum(
                        len(items) for items in results.values()
                    ),
                }
                try:
                    self.ledger_append("mining.multi_engine_failed", failure)
                except Exception:
                    pass
            raise MiningEngineError(
                "multi_engine_worker_failed_fail_closed"
            ) from exc

        partition_evidence = []
        winning_candidates = []
        physical_attempts = 0

        for partition_id, (left, right) in enumerate(partitions):
            replica_receipts = results[partition_id]
            if len(replica_receipts) != self.replicas:
                raise MiningEngineError(
                    "partition_replica_count_incomplete"
                )

            winner, votes, consensus_mode = _select_replica_consensus(
                replica_receipts
            )
            metrics = winner.get("metrics") or {}
            candidate = winner.get("candidate")
            expected_status = (
                "verified_candidate" if candidate is not None else "no_candidate"
            )
            verification = winner.get("verification") or {}

            if (
                winner.get("profile_id") != PROFILE_SHA256D_80
                or winner.get("verified") is not True
                or winner.get("status") != expected_status
                or verification.get("valid") is not True
                or winner.get("attempts") != right - left
                or metrics.get("nonce_range") != [left, right]
            ):
                raise MiningEngineError(
                    "partition_receipt_contract_failed"
                )

            physical_attempts += sum(
                int(item.get("attempts", 0))
                for item in replica_receipts
            )

            if candidate is not None:
                nonce = candidate.get("nonce")
                if (
                    isinstance(nonce, bool)
                    or not isinstance(nonce, int)
                    or not left <= nonce < right
                ):
                    raise MiningEngineError(
                        "partition_candidate_out_of_range"
                    )
                if not verify_sha256d_candidate(header, candidate, target):
                    raise MiningEngineError(
                        "independent_parent_candidate_verification_failed"
                    )
                winning_candidates.append(candidate)

            winner_signature = _replica_signature(winner)
            partition_evidence.append(
                {
                    "partition_id": partition_id,
                    "nonce_range": [left, right],
                    "replicas": self.replicas,
                    "matching_votes": votes,
                    "consensus": consensus_mode,
                    "status": winner.get("status"),
                    "candidate_nonce": (
                        candidate.get("nonce") if candidate else None
                    ),
                    "candidate_digest": (
                        candidate.get("digest_hex") if candidate else None
                    ),
                    "attempts_per_replica": right - left,
                    "replica_results": [
                        {
                            "replica_id": item.get("replica_id"),
                            "worker_pid": item.get("worker_pid"),
                            "agrees_with_consensus": (
                                _replica_signature(item) == winner_signature
                            ),
                            "status": item.get("status"),
                            "candidate_nonce": (
                                item.get("candidate") or {}
                            ).get("nonce"),
                        }
                        for item in replica_receipts
                    ],
                }
            )

        candidate = (
            min(winning_candidates, key=lambda item: item["nonce"])
            if winning_candidates
            else None
        )
        elapsed = max(time.perf_counter() - started, 1e-12)
        audit = None

        if candidate is not None:
            audit = audit_sha256d_end_of_block_bitflips(
                header, candidate["nonce"]
            )
            if (
                audit["padding_layout_valid"] is not True
                or audit["input_bits_tested"] != 640
                or audit["changed_digest_count"] != 640
                or audit["baseline_sha256d"] != candidate["digest_hex"]
            ):
                raise MiningEngineError(
                    "sha256d_end_of_block_audit_failed"
                )

        receipt = {
            "schema": "CRYPTIC-MULTI-ENGINE-MINING-RECEIPT/1",
            "correlation_id": correlation_id,
            "profile_id": PROFILE_SHA256D_80,
            "status": (
                "verified_candidate"
                if candidate is not None
                else "verified_no_candidate"
            ),
            "verified": True,
            "candidate": candidate,
            "verification": {
                "partition_coverage": (
                    "complete_disjoint_half_open_ranges"
                ),
                "replica_policy": (
                    "unanimous"
                    if self.replicas < 3
                    else "two_of_three_majority"
                ),
                "candidate_verification": (
                    "independent_parent_full_header_sha256d"
                ),
                "sha256d_bitflip_audit": (
                    "passed"
                    if audit is not None
                    else "not_applicable_no_candidate"
                ),
            },
            "request": request,
            "request_fingerprint": fingerprint,
            "partition_evidence": partition_evidence,
            "metrics": {
                "logical_attempts": max_attempts,
                "physical_attempts": physical_attempts,
                "replica_overhead_factor": (
                    physical_attempts / max_attempts
                ),
                "elapsed_seconds": elapsed,
                "logical_hashes_per_second": max_attempts / elapsed,
                "physical_hashes_per_second": (
                    physical_attempts / elapsed
                ),
                "engine_partitions": len(partitions),
                "replicas_per_partition": self.replicas,
                "process_pool_size": process_count,
                "nonce_range": [start_nonce, stop_nonce],
                "thermal_control_scope": (
                    "preflight_only"
                    if admission is not None
                    else "not_configured"
                ),
                "thermal_admission": admission,
                "sha256d_end_of_block_audit": audit,
            },
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        return self._commit(receipt)
