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

The reference controller performs admission and resource-unit accounting. It does not yet implement a priority queue, preemption, GPU partitioning, token-rate metering, or a distributed allocator. `TenantContractAuthority` now persists Ed25519-signed contracts in SQLite WAL/full-sync storage and, on restart, verifies the event chain and contract signatures before restoring active leases. It also records in-flight requests abandoned by process restart so ephemeral capacity is not silently treated as still occupied. Recovery is single-process; a shared transactional allocator and an independently retained ledger-head checkpoint remain open.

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

## 6. Reference tenant API and model runtime

The reference tenant API is implemented in `src/mining/tenant_api.py`:

- `MTLSTenantAuthenticator` maps the SHA-256 fingerprint of a verified client certificate to a tenant ID. It does not trust `X-Tenant-ID` or a tenant ID in the JSON body.
- `TenantWSGI` exposes authenticated `GET /v1/tenant/contracts`, `GET /v1/tenant/usage`, and `POST /v1/tenant/infer` routes.
- The WSGI app must sit behind a TLS terminator that validates client certificates and strips/replaces all client-supplied `SSL_CLIENT_*` headers. The app does not terminate TLS itself.

The tenant app can be composed with the existing worker API without sharing identities:

```python
tenant_app = TenantWSGI(tenant_authenticator, tenant_authority, model_service)
app = PoolWSGI(
    pool_coordinator,
    worker_authenticator=worker_authenticator,
    tenant_app=tenant_app,
)
```

`PoolWSGI` dispatches `/v1/tenant/*` to the tenant app before worker authentication; all other pool routes continue through the worker certificate authenticator.
- Request bodies are bounded, duplicate JSON keys and non-finite numbers are rejected, and inference prompts are never written to the usage ledger.

The model runtime is implemented in `src/mining/model_runtime.py`:

- `ModelRuntimeRegistry` binds a CRYPTIC model ID to an immutable revision and an administrator-configured adapter.
- `OllamaRuntimeAdapter` calls Ollama's native `/api/tags` and `/api/chat` endpoints. It checks the 64-character model digest before and after inference, uses bounded timeouts and response sizes, rejects redirects, and restricts outbound hosts.
- `TenantModelService` resolves the signed tenant lease, claims a tenant-scoped idempotency key, admits the workload, invokes the pinned runtime, records a redacted usage receipt, and releases the admission.
- Usage receipts persist input/output token counts, latency, byte counts, status, prompt SHA-256, model revision, contract digest and request ID. The usage table is checked against the append-only event chain on read.

The runtime adapter and tenant API have conformance tests. A live Ollama integration test is opt-in through `CRYPTIC_OLLAMA_BASE_URL`, `CRYPTIC_OLLAMA_MODEL`, and `CRYPTIC_OLLAMA_DIGEST`; no live Ollama endpoint has been configured or verified in this repository session. Usage metering is implemented; price calculation, invoices, settlement and billing reconciliation are not.

## 7. Required next integration steps

1. Add a CRYPTIC assistance dispatcher with mTLS service identity, capability enforcement, deadlines, cancellation and independent result validation.
2. Bind the administrator-managed runtime registry to CRYPTIC's canonical model registry and immutable artifact store.
3. Add price schedules, signed usage statements, invoice generation, billing reconciliation and dispute records.
4. Add queue fairness, weighted scheduling, backpressure, cancellation and resource-specific GPU/CPU/memory metering.
5. Add cross-process transactional capacity allocation before multi-worker deployment.
6. Add independent ledger-head anchoring, backup/restore, key rotation, rate limiting, TLS-gateway hardening, live Ollama verification and independent security review.

## 8. Production activation gates

The current Python controller, signed contract authority, mTLS WSGI API, Ollama adapter, and raw usage meter are single-process reference implementations. They are not yet a production tenant service. The API has not been deployed behind a verified TLS gateway, no live Ollama endpoint has been exercised, and multi-process scheduling, independent ledger-head anchoring, assistance dispatch, pricing/billing reconciliation, backup/restore and security review remain open.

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
