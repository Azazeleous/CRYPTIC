"""CRYPTIC tenant leasing and QoS admission primitives.

This module is the in-process policy/admission boundary for CRYPTIC model-runtime
workloads. It does not execute models, mine coins, move assets, or authenticate
tenants. Production transports must authenticate tenant identity before
constructing Workload objects; Ed25519 contracts and durable lifecycle records
are managed by TenantContractAuthority.
"""
from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any, Callable, Mapping


class TenantQoSError(ValueError):
    """A tenant lease or workload failed closed."""


class QoSClass(str, Enum):
    RESERVED = "reserved"
    INTERACTIVE = "interactive"
    ELASTIC = "elastic"
    ASSISTANCE = "cryptic_assistance"


class AssistanceReason(str, Enum):
    TENANT_REQUESTED = "tenant_requested"
    DEADLINE_RISK = "deadline_risk"
    CAPACITY_PRESSURE = "capacity_pressure"
    RUNTIME_DEGRADED = "runtime_degraded"


ALLOWED_ASSISTANCE_OPERATIONS = frozenset({
    "inference_fallback",
    "batch_acceleration",
    "retrieval",
    "indexing",
    "verification",
    "recovery_diagnostics",
})


def _positive_int(value: Any, field: str, *, allow_zero: bool = False) -> int:
    minimum = 0 if allow_zero else 1
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise TenantQoSError(field + "_invalid")
    return value


def _canonical_digest(value: Mapping[str, Any]) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=True, allow_nan=False).encode("ascii")
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class TenantLease:
    tenant_id: str
    lease_id: str
    model_id: str
    model_revision: str
    starts_at: int
    expires_at: int
    reserved_units: int
    burst_units: int
    max_concurrent_requests: int
    cryptic_assistance_enabled: bool = True
    assistance_units_per_request: int = 1

    def validate(self) -> None:
        for field in ("tenant_id", "lease_id", "model_id", "model_revision"):
            value = getattr(self, field)
            if not isinstance(value, str) or not value or len(value.encode("utf-8")) > 256:
                raise TenantQoSError(field + "_invalid")
        _positive_int(self.starts_at, "starts_at", allow_zero=True)
        _positive_int(self.expires_at, "expires_at")
        if self.expires_at <= self.starts_at:
            raise TenantQoSError("lease_window_invalid")
        _positive_int(self.reserved_units, "reserved_units", allow_zero=True)
        _positive_int(self.burst_units, "burst_units", allow_zero=True)
        _positive_int(self.max_concurrent_requests, "max_concurrent_requests")
        _positive_int(self.assistance_units_per_request, "assistance_units_per_request")
        if not isinstance(self.cryptic_assistance_enabled, bool):
            raise TenantQoSError("cryptic_assistance_enabled_invalid")


@dataclass(frozen=True)
class Workload:
    request_id: str
    tenant_id: str
    model_id: str
    operation: str
    resource_units: int
    submitted_at: int
    deadline_at: int | None = None

    def validate(self) -> None:
        for field in ("request_id", "tenant_id", "model_id"):
            value = getattr(self, field)
            if not isinstance(value, str) or not value or len(value.encode("utf-8")) > 256:
                raise TenantQoSError(field + "_invalid")
        if self.operation not in {"inference", "batch", "training", "retrieval", "indexing"}:
            raise TenantQoSError("operation_not_supported")
        _positive_int(self.resource_units, "resource_units")
        _positive_int(self.submitted_at, "submitted_at", allow_zero=True)
        if self.deadline_at is not None:
            _positive_int(self.deadline_at, "deadline_at")
            if self.deadline_at <= self.submitted_at:
                raise TenantQoSError("deadline_invalid")


@dataclass(frozen=True)
class Admission:
    schema: str
    request_id: str
    tenant_id: str
    lease_id: str
    qos_class: str
    route: str
    resource_units: int
    admitted_at: int
    policy_digest: str


@dataclass(frozen=True)
class AssistanceEnvelope:
    schema: str
    request_id: str
    tenant_id: str
    lease_id: str
    model_id: str
    operation: str
    reason: str
    resource_units: int
    issued_at: int
    expires_at: int
    capability_scope: tuple[str, ...]
    integrity_sha256: str


class TenantQoSScheduler:
    """Thread-safe, bounded admission controller for CRYPTIC model workloads.

    Tenant-reserved capacity and CRYPTIC assistance capacity are disjoint.
    Burst capacity is shared only within the primary model-runtime pool.
    This in-process controller is a single-process reference; multi-process
    deployments require a shared transactional allocator before activation.
    """

    def __init__(self, *, model_capacity_units: int, cryptic_assistance_capacity_units: int,
                 event_sink: Callable[[str, Mapping[str, Any]], Any] | None = None):
        _positive_int(model_capacity_units, "model_capacity_units")
        _positive_int(cryptic_assistance_capacity_units,
                      "cryptic_assistance_capacity_units", allow_zero=True)
        self.model_capacity_units = model_capacity_units
        self.cryptic_assistance_capacity_units = cryptic_assistance_capacity_units
        self._leases: dict[str, TenantLease] = {}
        self._active: dict[str, tuple[Workload, Admission]] = {}
        if event_sink is not None and not callable(event_sink):
            raise TenantQoSError("event_sink_invalid")
        self._event_sink = event_sink
        self._assistance_active: dict[str, AssistanceEnvelope] = {}
        self._lock = threading.RLock()

    def _emit(self, event_type: str, payload: Mapping[str, Any]) -> None:
        if self._event_sink is not None:
            self._event_sink(event_type, payload)

    def set_event_sink(self, event_sink: Callable[[str, Mapping[str, Any]], Any]) -> None:
        if not callable(event_sink):
            raise TenantQoSError("event_sink_invalid")
        with self._lock:
            if self._event_sink is not None and self._event_sink != event_sink:
                raise TenantQoSError("event_sink_already_configured")
            self._event_sink = event_sink

    def register_lease(self, lease: TenantLease, *, record_event: bool = True) -> dict[str, Any]:
        lease.validate()
        with self._lock:
            if lease.lease_id in self._leases:
                if self._leases[lease.lease_id] == lease:
                    return {"registered": True, "replayed": True, "lease_id": lease.lease_id}
                raise TenantQoSError("lease_id_conflict")
            reserved = sum(
                item.reserved_units for item in self._leases.values()
                if item.starts_at < lease.expires_at and lease.starts_at < item.expires_at
            )
            if reserved + lease.reserved_units > self.model_capacity_units:
                raise TenantQoSError("reserved_capacity_exceeded")
            if any(item.tenant_id == lease.tenant_id and item.expires_at > lease.starts_at
                   and lease.expires_at > item.starts_at for item in self._leases.values()):
                raise TenantQoSError("overlapping_tenant_lease")
            if record_event:
                self._emit("lease_registered", asdict(lease))
            self._leases[lease.lease_id] = lease
            return {"registered": True, "replayed": False, "lease_id": lease.lease_id}

    def restore_lease(self, lease: TenantLease) -> dict[str, Any]:
        """Restore a previously signed, persisted lease without duplicating its audit event."""
        return self.register_lease(lease, record_event=False)

    def revoke_lease(self, lease_id: str, *, record_event: bool = True) -> dict[str, Any]:
        with self._lock:
            if lease_id not in self._leases:
                raise TenantQoSError("lease_not_found")
            if any(admission.lease_id == lease_id for _, admission in self._active.values()):
                raise TenantQoSError("lease_has_active_workloads")
            if any(envelope.lease_id == lease_id for envelope in self._assistance_active.values()):
                raise TenantQoSError("lease_has_active_assistance")
            if record_event:
                self._emit("lease_revoked", {"lease_id": lease_id})
            del self._leases[lease_id]
            return {"revoked": True, "lease_id": lease_id}

    def _active_units(self) -> int:
        return sum(admission.resource_units for _, admission in self._active.values())

    def _tenant_active(self, tenant_id: str) -> int:
        return sum(1 for workload, _ in self._active.values()
                   if workload.tenant_id == tenant_id)

    def admit(self, workload: Workload) -> Admission:
        workload.validate()
        with self._lock:
            if workload.request_id in self._assistance_active:
                raise TenantQoSError("request_id_conflict")
            existing = self._active.get(workload.request_id)
            if existing is not None:
                if existing[0] == workload:
                    return existing[1]
                raise TenantQoSError("request_id_conflict")
            lease = next((item for item in self._leases.values()
                          if item.tenant_id == workload.tenant_id
                          and item.model_id == workload.model_id
                          and item.starts_at <= workload.submitted_at < item.expires_at), None)
            if lease is None:
                raise TenantQoSError("active_model_lease_required")
            if self._tenant_active(workload.tenant_id) >= lease.max_concurrent_requests:
                raise TenantQoSError("tenant_concurrency_limit")
            active = self._active_units()
            if active + workload.resource_units > self.model_capacity_units:
                raise TenantQoSError("model_capacity_exhausted")
            tenant_units = sum(admission.resource_units for item, admission
                               in self._active.values()
                               if item.tenant_id == workload.tenant_id)
            if tenant_units + workload.resource_units <= lease.reserved_units:
                qos = QoSClass.RESERVED
                route = "cryptic_model_reserved"
            elif tenant_units + workload.resource_units <= lease.reserved_units + lease.burst_units:
                other_reserved_headroom = 0
                for other in self._leases.values():
                    if (other.tenant_id == workload.tenant_id
                            or not other.starts_at <= workload.submitted_at < other.expires_at):
                        continue
                    other_active = sum(
                        admission.resource_units for item, admission in self._active.values()
                        if item.tenant_id == other.tenant_id
                    )
                    other_reserved_headroom += max(0, other.reserved_units - other_active)
                if active + workload.resource_units + other_reserved_headroom > self.model_capacity_units:
                    raise TenantQoSError("other_tenant_reserved_capacity_protected")
                qos = QoSClass.INTERACTIVE if workload.operation == "inference" else QoSClass.ELASTIC
                route = "cryptic_model_burst"
            else:
                raise TenantQoSError("tenant_entitlement_exhausted")
            policy = {
                "lease_id": lease.lease_id, "tenant_id": lease.tenant_id,
                "model_id": lease.model_id, "model_revision": lease.model_revision,
                "qos_class": qos.value, "route": route,
                "resource_units": workload.resource_units,
            }
            admission = Admission(
                schema="CRYPTIC-TENANT-ADMISSION/1",
                request_id=workload.request_id,
                tenant_id=workload.tenant_id,
                lease_id=lease.lease_id,
                qos_class=qos.value,
                route=route,
                resource_units=workload.resource_units,
                admitted_at=workload.submitted_at,
                policy_digest=_canonical_digest(policy),
            )
            self._emit("workload_admitted", asdict(admission))
            self._active[workload.request_id] = (workload, admission)
            return admission

    def request_assistance(
        self, workload: Workload, *, reason: AssistanceReason,
        operation: str, issued_at: int,
    ) -> AssistanceEnvelope:
        workload.validate()
        _positive_int(issued_at, "issued_at", allow_zero=True)
        if workload.submitted_at > issued_at:
            raise TenantQoSError("assistance_issued_before_request")
        if not isinstance(reason, AssistanceReason):
            raise TenantQoSError("assistance_reason_invalid")
        if operation not in ALLOWED_ASSISTANCE_OPERATIONS:
            raise TenantQoSError("assistance_operation_not_allowed")
        with self._lock:
            lease = next((item for item in self._leases.values()
                          if item.tenant_id == workload.tenant_id
                          and item.model_id == workload.model_id
                          and item.starts_at <= issued_at < item.expires_at), None)
            if lease is None or not lease.cryptic_assistance_enabled:
                raise TenantQoSError("cryptic_assistance_not_entitled")
            if workload.request_id in self._active:
                raise TenantQoSError("request_id_conflict")
            if workload.request_id in self._assistance_active:
                existing = self._assistance_active[workload.request_id]
                if (existing.tenant_id == workload.tenant_id
                        and existing.lease_id == lease.lease_id
                        and existing.model_id == workload.model_id
                        and existing.operation == operation
                        and existing.reason == reason.value
                        and existing.issued_at == issued_at
                        and existing.resource_units == lease.assistance_units_per_request):
                    return existing
                raise TenantQoSError("assistance_request_id_conflict")
            used = sum(item.resource_units for item in self._assistance_active.values())
            units = lease.assistance_units_per_request
            if used + units > self.cryptic_assistance_capacity_units:
                raise TenantQoSError("cryptic_assistance_capacity_exhausted")
            body = {
                "schema": "CRYPTIC-ASSISTANCE-ENVELOPE/1",
                "request_id": workload.request_id,
                "tenant_id": workload.tenant_id,
                "lease_id": lease.lease_id,
                "model_id": workload.model_id,
                "operation": operation,
                "reason": reason.value,
                "resource_units": units,
                "issued_at": issued_at,
                "expires_at": min(issued_at + 120, lease.expires_at),
                "capability_scope": [operation],
            }
            envelope = AssistanceEnvelope(
                schema=body["schema"], request_id=body["request_id"],
                tenant_id=body["tenant_id"], lease_id=body["lease_id"],
                model_id=body["model_id"], operation=body["operation"],
                reason=body["reason"], resource_units=units,
                issued_at=body["issued_at"], expires_at=body["expires_at"],
                capability_scope=tuple(body["capability_scope"]),
                integrity_sha256=_canonical_digest(body),
            )
            self._emit("assistance_issued", asdict(envelope))
            self._assistance_active[workload.request_id] = envelope
            return envelope

    def release(self, request_id: str) -> dict[str, Any]:
        if not isinstance(request_id, str) or not request_id or len(request_id.encode("utf-8")) > 256:
            raise TenantQoSError("request_id_invalid")
        with self._lock:
            if request_id in self._active:
                self._emit("workload_released", {"request_id": request_id, "pool": "model"})
                del self._active[request_id]
                return {"released": True, "pool": "model", "request_id": request_id}
            if request_id in self._assistance_active:
                self._emit("assistance_released", {"request_id": request_id, "pool": "cryptic_assistance"})
                del self._assistance_active[request_id]
                return {"released": True, "pool": "cryptic_assistance", "request_id": request_id}
            raise TenantQoSError("active_request_not_found")

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "schema": "CRYPTIC-TENANT-QOS-STATUS/1",
                "model_capacity_units": self.model_capacity_units,
                "model_active_units": self._active_units(),
                "model_available_units": self.model_capacity_units - self._active_units(),
                "cryptic_assistance_capacity_units": self.cryptic_assistance_capacity_units,
                "cryptic_assistance_active_units": sum(
                    item.resource_units for item in self._assistance_active.values()
                ),
                "registered_leases": len(self._leases),
                "active_model_requests": len(self._active),
                "active_assistance_requests": len(self._assistance_active),
            }
