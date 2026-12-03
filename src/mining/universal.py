"""Cross-domain, read-only discovery orchestration for CRYPTIC.

The engine coordinates registered knowledge, repository, data, digital-asset,
computational, and infrastructure adapters. It does not implement network
scanners, wallet access, transfers, consensus mining, or privilege escalation.
Adapters are explicit, bounded, and read-only; persistence is an injected
append-only sink so the caller controls the authoritative ledger.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import time
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

SCHEMA = "cryptic.universal-mining.v1"
DOMAINS = (
    "knowledge",
    "repository",
    "data",
    "digital_asset",
    "computational",
    "infrastructure",
)
DEFAULT_LIMIT = 100
MAX_LIMIT = 1000
MAX_RECORD_BYTES = 262_144
_SOURCE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_SENSITIVE_FIELD = re.compile(
    r"(?:private[_-]?key|mnemonic|seed[_-]?phrase|password|secret|"
    r"authorization|api[_-]?key|access[_-]?token|refresh[_-]?token|credential)",
    re.IGNORECASE,
)
_CORRELATION_FIELDS = (
    "canonical_asset_id",
    "transaction_hash",
    "content_sha256",
    "repository_full_name",
    "evidence_id",
    "wallet_address",
)


class UniversalMiningError(ValueError):
    """Invalid universal-mining configuration or request."""


@dataclass(frozen=True, slots=True)
class MiningSource:
    """An explicitly registered read-only discovery adapter."""

    source_id: str
    domain: str
    discover: Callable[[Mapping[str, Any], int], Iterable[Mapping[str, Any]]]
    read_only: bool = True
    enabled: bool = True

    def validate(self) -> None:
        if not isinstance(self.source_id, str) or not _SOURCE_ID.fullmatch(self.source_id):
            raise UniversalMiningError("source_id_invalid")
        if self.domain not in DOMAINS:
            raise UniversalMiningError("source_domain_unsupported")
        if not callable(self.discover):
            raise UniversalMiningError("source_discover_must_be_callable")
        if self.read_only is not True:
            raise UniversalMiningError("source_must_be_read_only")
        if not isinstance(self.enabled, bool):
            raise UniversalMiningError("source_enabled_must_be_boolean")


@dataclass(frozen=True, slots=True)
class DiscoveryRecord:
    schema: str
    observation_id: str
    artifact_id: str
    domain: str
    source_id: str
    observed_at: int
    status: str
    payload_sha256: str
    payload: Mapping[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "observation_id": self.observation_id,
            "artifact_id": self.artifact_id,
            "domain": self.domain,
            "source_id": self.source_id,
            "observed_at": self.observed_at,
            "status": self.status,
            "payload_sha256": self.payload_sha256,
            "payload": dict(self.payload),
        }


@dataclass(frozen=True, slots=True)
class Correlation:
    schema: str
    relation_id: str
    field: str
    value_sha256: str
    observation_ids: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "relation_id": self.relation_id,
            "field": self.field,
            "value_sha256": self.value_sha256,
            "observation_ids": list(self.observation_ids),
        }


@dataclass(frozen=True, slots=True)
class DiscoveryBatch:
    schema: str
    run_id: str
    domain: str
    started_at: int
    records: tuple[DiscoveryRecord, ...]
    correlations: tuple[Correlation, ...]
    errors: tuple[Mapping[str, Any], ...]
    persisted: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "run_id": self.run_id,
            "domain": self.domain,
            "started_at": self.started_at,
            "records": [item.to_dict() for item in self.records],
            "correlations": [item.to_dict() for item in self.correlations],
            "errors": [dict(item) for item in self.errors],
            "persisted": self.persisted,
        }


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")


def _normalize_json(value: Any, *, depth: int = 0) -> Any:
    if depth > 32:
        raise UniversalMiningError("payload_nesting_limit_exceeded")
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise UniversalMiningError("payload_non_finite_number")
        return value
    if isinstance(value, list):
        return [_normalize_json(item, depth=depth + 1) for item in value]
    if isinstance(value, Mapping):
        normalized: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise UniversalMiningError("payload_key_must_be_string")
            if _SENSITIVE_FIELD.search(key):
                raise UniversalMiningError("sensitive_field_detected")
            normalized[key] = _normalize_json(item, depth=depth + 1)
        return normalized
    raise UniversalMiningError("payload_must_be_json_compatible")


def _digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _limit(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_LIMIT:
        raise UniversalMiningError("limit_out_of_bounds")
    return value


class UniversalMiningEngine:
    """Bounded multi-domain discovery coordinator with explicit source grants.

    A source callback receives a sanitized query and a hard item limit. It must
    be read-only and return JSON-compatible mappings. No adapter is contacted
    unless it has first been registered by the caller.
    """

    def __init__(
        self,
        *,
        receipt_sink: Callable[[Mapping[str, Any]], Any] | None = None,
        clock: Callable[[], float] = time.time,
        max_record_bytes: int = MAX_RECORD_BYTES,
    ) -> None:
        if receipt_sink is not None and not callable(receipt_sink):
            raise UniversalMiningError("receipt_sink_must_be_callable")
        if not callable(clock):
            raise UniversalMiningError("clock_must_be_callable")
        if isinstance(max_record_bytes, bool) or not isinstance(max_record_bytes, int) or not 1 <= max_record_bytes <= MAX_RECORD_BYTES:
            raise UniversalMiningError("max_record_bytes_out_of_bounds")
        self._receipt_sink = receipt_sink
        self._clock = clock
        self._max_record_bytes = max_record_bytes
        self._sources: dict[str, MiningSource] = {}

    def register_source(self, source: MiningSource) -> None:
        if not isinstance(source, MiningSource):
            raise UniversalMiningError("source_must_be_MiningSource")
        source.validate()
        if source.source_id in self._sources:
            raise UniversalMiningError("source_id_already_registered")
        self._sources[source.source_id] = source

    def registered_sources(self, domain: str | None = None) -> tuple[str, ...]:
        if domain is not None and domain not in DOMAINS:
            raise UniversalMiningError("source_domain_unsupported")
        return tuple(sorted(
            source_id for source_id, source in self._sources.items()
            if source.enabled and (domain is None or source.domain == domain)
        ))

    def run(
        self,
        domain: str,
        *,
        query: Mapping[str, Any] | None = None,
        source_ids: Iterable[str] | None = None,
        limit: int = DEFAULT_LIMIT,
    ) -> DiscoveryBatch:
        if domain not in DOMAINS:
            raise UniversalMiningError("mining_domain_unsupported")
        bounded_limit = _limit(limit)
        safe_query = _normalize_json(dict(query or {}))
        if not isinstance(safe_query, dict):
            raise UniversalMiningError("query_must_be_object")

        selected = tuple(source_ids) if source_ids is not None else self.registered_sources(domain)
        if any(not isinstance(source_id, str) for source_id in selected):
            raise UniversalMiningError("source_id_must_be_string")
        if len(set(selected)) != len(selected):
            raise UniversalMiningError("duplicate_source_id_requested")
        for source_id in selected:
            source = self._sources.get(source_id)
            if source is None or not source.enabled:
                raise UniversalMiningError("source_not_registered_or_disabled")
            if source.domain != domain:
                raise UniversalMiningError("source_domain_mismatch")

        started_at = int(self._clock())
        if started_at < 0:
            raise UniversalMiningError("clock_before_unix_epoch")
        run_material = _canonical({
            "schema": SCHEMA,
            "domain": domain,
            "started_at": started_at,
            "query": safe_query,
            "sources": list(selected),
            "limit": bounded_limit,
        })
        run_id = _digest(run_material)
        records: list[DiscoveryRecord] = []
        errors: list[Mapping[str, Any]] = []
        remaining = bounded_limit

        for source_id in selected:
            if remaining <= 0:
                break
            source = self._sources[source_id]
            try:
                found = source.discover(safe_query, remaining)
                if found is None:
                    raise UniversalMiningError("source_returned_none")
                iterator = iter(found)
                for ordinal, raw in enumerate(iterator):
                    if remaining <= 0:
                        break
                    remaining -= 1
                    if not isinstance(raw, Mapping):
                        errors.append({"source_id": source_id, "item": ordinal, "code": "item_not_object"})
                        continue
                    try:
                        payload = _normalize_json(raw)
                        encoded = _canonical(payload)
                        if len(encoded) > self._max_record_bytes:
                            raise UniversalMiningError("payload_size_limit_exceeded")
                    except (UniversalMiningError, TypeError, ValueError):
                        errors.append({
                            "source_id": source_id,
                            "item": ordinal,
                            "code": "item_rejected",
                        })
                        continue

                    payload_digest = _digest(encoded)
                    artifact_id = _digest(_canonical({
                        "schema": SCHEMA,
                        "domain": domain,
                        "payload_sha256": payload_digest,
                    }))
                    observation_id = _digest(_canonical({
                        "run_id": run_id,
                        "source_id": source_id,
                        "ordinal": ordinal,
                        "payload_sha256": payload_digest,
                    }))
                    records.append(DiscoveryRecord(
                        schema=SCHEMA,
                        observation_id=observation_id,
                        artifact_id=artifact_id,
                        domain=domain,
                        source_id=source_id,
                        observed_at=started_at,
                        status="observed",
                        payload_sha256=payload_digest,
                        payload=payload,
                    ))
            except Exception as exc:
                errors.append({
                    "source_id": source_id,
                    "code": "source_execution_failed",
                    "error_type": type(exc).__name__,
                })

        correlations = correlate_records(records)
        persisted = False
        if self._receipt_sink is not None:
            persistence_errors = 0
            for record in records:
                try:
                    result = self._receipt_sink(record.to_dict())
                    if result is False:
                        persistence_errors += 1
                except Exception:
                    persistence_errors += 1
            persisted = persistence_errors == 0
            if persistence_errors:
                errors.append({
                    "source_id": "receipt_sink",
                    "code": "receipt_persistence_failed",
                    "failed_records": persistence_errors,
                })

        return DiscoveryBatch(
            schema=SCHEMA,
            run_id=run_id,
            domain=domain,
            started_at=started_at,
            records=tuple(records),
            correlations=correlations,
            errors=tuple(errors),
            persisted=persisted,
        )

    def run_all(
        self,
        *,
        queries: Mapping[str, Mapping[str, Any]] | None = None,
        limit_per_domain: int = DEFAULT_LIMIT,
    ) -> tuple[DiscoveryBatch, ...]:
        bounded_limit = _limit(limit_per_domain)
        safe_queries = queries or {}
        unknown = set(safe_queries) - set(DOMAINS)
        if unknown:
            raise UniversalMiningError("query_domain_unsupported")
        batches = []
        for domain in DOMAINS:
            if self.registered_sources(domain):
                batches.append(self.run(
                    domain,
                    query=safe_queries.get(domain),
                    limit=bounded_limit,
                ))
        return tuple(batches)


def correlate_records(
    records: Iterable[DiscoveryRecord],
    *,
    fields: tuple[str, ...] = _CORRELATION_FIELDS,
) -> tuple[Correlation, ...]:
    """Create exact-value correlation edges without exposing matched values.

    Correlation is evidence of a shared field value, not proof of common
    ownership, causation, identity, or economic control.
    """
    groups: dict[tuple[str, str], list[str]] = {}
    for record in records:
        for field in fields:
            value = record.payload.get(field)
            if isinstance(value, str) and value:
                value_digest = _digest(value.strip().casefold().encode("utf-8"))
                groups.setdefault((field, value_digest), []).append(record.observation_id)

    edges = []
    for (field, value_digest), observation_ids in sorted(groups.items()):
        unique_ids = tuple(sorted(set(observation_ids)))
        if len(unique_ids) < 2:
            continue
        relation_id = _digest(_canonical({
            "schema": "cryptic.mining-correlation.v1",
            "field": field,
            "value_sha256": value_digest,
            "observation_ids": list(unique_ids),
        }))
        edges.append(Correlation(
            schema="cryptic.mining-correlation.v1",
            relation_id=relation_id,
            field=field,
            value_sha256=value_digest,
            observation_ids=unique_ids,
        ))
    return tuple(edges)
