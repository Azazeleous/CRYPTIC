# CRYPTIC Model Tenancy & QoS v1

**Status:** implemented reference admission controller; integration and production deployment gates remain open.  
**Scope:** CRYPTIC only. THE MINT may consume CRYPTIC APIs later, but does not own model scheduling, tenant policy, execution, or proof authority.

## 1. Product boundary

CRYPTIC leases access to CRYPTIC-registered model runtimes under a time-bounded tenant contract. A lease binds one tenant to one model identifier and immutable model revision, a validity window, reserved capacity, burst allowance, concurrency ceiling, and optional CRYPTIC assistance entitlement.

This is a compute/model service tenancy contract. It is not a sale or transfer of model ownership, model weights, customer data, wallet assets, or mining rewards.

## 2. Execution architecture

```text
Tenant / Enterprise
    |
    | authenticated request (identity injected by trusted gateway)
    v
CRYPTIC Tenant API
    |
    v
Tenant Lease Registry ---- Contract / entitlement authority
    |
    v
CRYPTIC QoS Admission Controller
    |                         |
    | P0 reserved             | bounded CRYPTIC assistance
    | P1 interactive          | separate resource pool
    | P2 elastic              v
    v                    CRYPTIC Assistance Adapter
CRYPTIC Model Runtime        |
    |                        | scoped task envelope
    +-----------+------------+
                v
       Independent result checks
                |
                v
       Usage / event ledger
                |
                v
       Tenant usage and billing export
```

## 3. QoS classes

| Class | Purpose | Capacity rule |
|---|---|---|
| RESERVED | Contracted baseline | Reserved tenant entitlement |
| INTERACTIVE | Latency-sensitive inference | Tenant burst allowance and primary pool capacity |
| ELASTIC | Batch, training, retrieval and indexing | Tenant burst allowance and primary pool capacity |
| CRYPTIC_ASSISTANCE | Explicitly entitled fallback, verification or recovery work | Separate CRYPTIC assistance capacity; never borrows another tenant's reservation |

The initial reference controller performs admission and resource-unit accounting. It does not yet implement a priority queue, preemption, GPU partitioning, token-rate metering, or a distributed allocator. `TenantEventLedger` provides a durable SQLite WAL/full-sync append-only hash-chained audit stream for lease, admission, assistance and release lifecycle events. The journal is not yet a replayable source of scheduler state: lease recovery and active-work reconciliation must be implemented before restart-safe production operation.

## 4. CRYPTIC assistance contract

Assistance can be requested for tenant-requested support, deadline risk, capacity pressure, or runtime degradation. It is separately entitled and capacity-bounded. The v1 envelope scopes exactly one allowlisted operation:

- inference_fallback
- batch_acceleration
- retrieval
- indexing
- verification
- recovery_diagnostics

The envelope carries tenant, lease, model, request, reason, issue/expiry time, resource units, capability scope, and a canonical SHA-256 integrity digest. The digest detects accidental or unauthorized mutation only; it is not authentication, a digital signature, or authorization. Production dispatch requires authenticated mTLS or equivalent service identity, signature/key policy where appropriate, replay protection, and independent result validation.

CRYPTIC assistance must not silently read tenant data outside the request scope, access wallet credentials, sign transactions, or execute arbitrary shell/code. A tenant must explicitly enable assistance in its lease. The operator must configure the adapter's data boundary and retention policy before dispatch is enabled.

## 5. Lease and accounting invariants

1. Tenant identity comes from a trusted authenticated transport, never a request body field.
2. A lease is bound to tenant, model ID, model revision, start and expiry.
3. A tenant cannot exceed reserved plus burst units or its concurrency limit.
4. Sum of registered reserved units cannot exceed configured model capacity.
5. Assistance capacity is separate from the primary model capacity.
6. A lease cannot be revoked while model or assistance work remains active.
7. Request IDs are idempotent while active; conflicting reuse fails closed.
8. Release is required after completion or cancellation.
9. Contract billing must be derived from durable, independently reconciled usage events, not from this in-memory controller's status snapshot.
10. Mining shares, internal mining credits, tenant service usage, and customer payment balances are distinct ledgers.

## 6. Existing CRYPTIC components reused

- `src/mining/pool_service.py`: durable signed job lifecycle and authenticated worker binding.
- `src/mining/pool_protocol.py`: signed bounded work envelope.
- `src/mining/pool_http.py`: fail-closed WSGI transport and mTLS worker identity boundary.
- `src/consensus/pool_admission.py`: independent proof admission.
- `src/consensus/pool_ledger.py`: append-only hash-chained accepted-share evidence.
- `src/consensus/pool_settlement.py`: finalized-block internal nonredeemable credit ledger; not customer billing or external payouts.
- `models/`: provider-independent model interface, local inference, routing, training, evaluation and registry area.

Mining pool protocols are not repurposed as model-inference protocols. The tenancy controller is a separate policy boundary under `src/mining` pending a future module reorganization.

## 7. Required next integration steps

1. Connect the lease registry to CRYPTIC's durable, signed contract/policy store.
2. Add trusted tenant authentication and tenant-scoped API routes; do not reuse worker identity as tenant identity.
3. Bind admission to the existing model registry and immutable model revision.
4. Add a model-runtime adapter interface and concrete local runtime adapter.
5. Add a CRYPTIC assistance dispatcher with mTLS service identity, capability enforcement, deadlines, cancellation and bounded payloads.
6. Persist every admission, release, rejection, assistance dispatch and result as append-only events with chain verification.
7. Add token, time, memory, GPU/CPU, storage and egress metering; reconcile against signed lease limits.
8. Add queue fairness, weighted scheduling, backpressure and cancellation semantics.
9. Add cross-process transactional capacity allocation before multi-worker deployment.
10. Add backup/restore, key rotation, rate limiting, tenant isolation and independent security review.

## 8. Production activation gates

The current Python controller is a single-process reference admission implementation. The optional event ledger persists lifecycle evidence but does not restore scheduler state after a process restart. It is not yet a production tenant service. Production requires all of the following:

- authenticated tenant identity and authorization;
- durable lease and event storage;
- shared transactional scheduler across runtime workers;
- real model runtime integration and model revision pinning;
- real CRYPTIC assistance adapter and independent output validation;
- per-tenant data isolation, retention and deletion controls;
- rate limits, quotas, abuse protection and operational monitoring;
- usage reconciliation, billing controls and dispute records;
- security review, load tests, failure/recovery drills and documented SLO evidence.

No production capacity, model availability, mining revenue, profitability, or external payout is implied by this v1 integration.
