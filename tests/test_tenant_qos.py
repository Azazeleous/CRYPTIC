"""Conformance tests for CRYPTIC tenant leasing and QoS admission."""
import unittest

from src.mining.tenant_qos import (
    AssistanceReason, TenantLease, TenantQoSError, TenantQoSScheduler, Workload,
)


def lease(**changes):
    values = dict(
        tenant_id="tenant-a", lease_id="lease-a", model_id="gaia-core",
        model_revision="rev-001", starts_at=100, expires_at=1000,
        reserved_units=4, burst_units=2, max_concurrent_requests=4,
        cryptic_assistance_enabled=True, assistance_units_per_request=1,
    )
    values.update(changes)
    return TenantLease(**values)


def workload(**changes):
    values = dict(
        request_id="req-1", tenant_id="tenant-a", model_id="gaia-core",
        operation="inference", resource_units=2, submitted_at=150,
        deadline_at=200,
    )
    values.update(changes)
    return Workload(**values)


class TenantQoSTests(unittest.TestCase):
    def test_reserved_capacity_admission_and_idempotent_replay(self):
        scheduler = TenantQoSScheduler(model_capacity_units=8, cryptic_assistance_capacity_units=2)
        scheduler.register_lease(lease())
        admitted = scheduler.admit(workload())
        self.assertEqual(admitted.qos_class, "reserved")
        self.assertEqual(scheduler.admit(workload()), admitted)
        self.assertEqual(scheduler.status()["model_active_units"], 2)

    def test_burst_admission_is_distinct_from_reserved_capacity(self):
        scheduler = TenantQoSScheduler(model_capacity_units=8, cryptic_assistance_capacity_units=2)
        scheduler.register_lease(lease())
        scheduler.admit(workload(request_id="r1", resource_units=4))
        burst = scheduler.admit(workload(request_id="r2", resource_units=2))
        self.assertEqual(burst.qos_class, "interactive")
        self.assertEqual(burst.route, "cryptic_model_burst")

    def test_tenant_entitlement_fails_closed(self):
        scheduler = TenantQoSScheduler(model_capacity_units=4, cryptic_assistance_capacity_units=1)
        scheduler.register_lease(lease(reserved_units=2, burst_units=0))
        scheduler.admit(workload(resource_units=2))
        with self.assertRaisesRegex(TenantQoSError, "tenant_entitlement_exhausted"):
            scheduler.admit(workload(request_id="r2", resource_units=1))

    def test_reserved_capacity_cannot_be_overcommitted_in_overlapping_windows(self):
        scheduler = TenantQoSScheduler(model_capacity_units=4, cryptic_assistance_capacity_units=1)
        scheduler.register_lease(lease(reserved_units=3))
        with self.assertRaisesRegex(TenantQoSError, "reserved_capacity_exceeded"):
            scheduler.register_lease(lease(tenant_id="tenant-b", lease_id="lease-b", reserved_units=2))

    def test_burst_cannot_consume_another_tenants_reserved_headroom(self):
        scheduler = TenantQoSScheduler(model_capacity_units=8, cryptic_assistance_capacity_units=1)
        scheduler.register_lease(lease(reserved_units=4, burst_units=4))
        scheduler.register_lease(lease(
            tenant_id="tenant-b", lease_id="lease-b", reserved_units=4,
            burst_units=0,
        ))
        scheduler.admit(workload(request_id="a-reserved", resource_units=4))
        with self.assertRaisesRegex(TenantQoSError, "other_tenant_reserved_capacity_protected"):
            scheduler.admit(workload(request_id="a-burst", resource_units=1))

    def test_non_overlapping_leases_reuse_capacity(self):
        scheduler = TenantQoSScheduler(model_capacity_units=4, cryptic_assistance_capacity_units=1)
        scheduler.register_lease(lease(reserved_units=4, starts_at=100, expires_at=200))
        scheduler.register_lease(lease(
            tenant_id="tenant-b", lease_id="lease-b",
            reserved_units=4, starts_at=200, expires_at=300,
        ))
        self.assertEqual(scheduler.status()["registered_leases"], 2)

    def test_cryptic_assistance_uses_separate_capacity_and_scoped_envelope(self):
        scheduler = TenantQoSScheduler(model_capacity_units=4, cryptic_assistance_capacity_units=1)
        scheduler.register_lease(lease())
        envelope = scheduler.request_assistance(
            workload(request_id="assist-1"),
            reason=AssistanceReason.DEADLINE_RISK,
            operation="inference_fallback", issued_at=160,
        )
        self.assertEqual(envelope.schema, "CRYPTIC-ASSISTANCE-ENVELOPE/1")
        self.assertEqual(envelope.capability_scope, ("inference_fallback",))
        self.assertEqual(len(envelope.integrity_sha256), 64)
        self.assertEqual(scheduler.status()["model_active_units"], 0)
        self.assertEqual(scheduler.status()["cryptic_assistance_active_units"], 1)

    def test_assistance_is_not_available_without_tenant_entitlement(self):
        scheduler = TenantQoSScheduler(model_capacity_units=4, cryptic_assistance_capacity_units=1)
        scheduler.register_lease(lease(cryptic_assistance_enabled=False))
        with self.assertRaisesRegex(TenantQoSError, "cryptic_assistance_not_entitled"):
            scheduler.request_assistance(
                workload(), reason=AssistanceReason.TENANT_REQUESTED,
                operation="retrieval", issued_at=160,
            )

    def test_assistance_capacity_is_bounded_and_operation_allowlisted(self):
        scheduler = TenantQoSScheduler(model_capacity_units=4, cryptic_assistance_capacity_units=1)
        scheduler.register_lease(lease())
        scheduler.request_assistance(
            workload(request_id="assist-1"), reason=AssistanceReason.CAPACITY_PRESSURE,
            operation="retrieval", issued_at=160,
        )
        with self.assertRaisesRegex(TenantQoSError, "cryptic_assistance_capacity_exhausted"):
            scheduler.request_assistance(
                workload(request_id="assist-2"), reason=AssistanceReason.CAPACITY_PRESSURE,
                operation="retrieval", issued_at=160,
            )
        with self.assertRaisesRegex(TenantQoSError, "assistance_operation_not_allowed"):
            scheduler.request_assistance(
                workload(request_id="assist-3"), reason=AssistanceReason.RUNTIME_DEGRADED,
                operation="arbitrary_shell", issued_at=160,
            )

    def test_lease_revocation_requires_drained_workloads(self):
        scheduler = TenantQoSScheduler(model_capacity_units=8, cryptic_assistance_capacity_units=2)
        scheduler.register_lease(lease())
        scheduler.admit(workload())
        with self.assertRaisesRegex(TenantQoSError, "lease_has_active_workloads"):
            scheduler.revoke_lease("lease-a")
        scheduler.release("req-1")
        self.assertTrue(scheduler.revoke_lease("lease-a")["revoked"])


if __name__ == "__main__":
    unittest.main()
