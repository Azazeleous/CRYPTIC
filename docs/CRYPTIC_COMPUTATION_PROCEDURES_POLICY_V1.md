# CRYPTIC Computation Procedures & Policy (CCPP) v1.0

**Status:** implemented on the feature branch; integration and security review pending.
**Scope:** shared policy boundary for Cryptic, GAIA/NEXUS, ADAM, GOD and SOS data/computation adapters.

## Governing lifecycle

`DISCOVER → AUTHORIZE → IDENTIFY → SEGMENT → ENCRYPT → VERIFY → ADMIT → RECEIPT → ROUTE`

Every data source must provide a stable source identifier, declared purpose,
classification, explicit consent/authorization, and bounded size. Untrusted
payloads are data, never executable policy. Unknown or missing evidence is
HOLD, not PASS.

## Universal data-handling controls

- Explicit authorization and consent are mandatory at the adapter boundary.
- Data classification is one of public, internal, confidential, restricted.
- Payload and segment limits are enforced before processing.
- Segments are independently authenticated with AES-256-GCM. The implementation
  uses the maintained `cryptography` package; it does not implement AES.
- Associated data binds object ID, source, purpose, classification, segment
  index/count, and original size. Reordering, substitution, and tampering fail.
- Keys remain caller-managed; no keys, plaintext, seed phrases, tokens, or
  private payloads are placed in receipts.
- A hash-chained JSONL receipt ledger is appended and fsynced. This is
  tamper-evident local provenance, not a substitute for an independently
  anchored trust root, signed checkpoint, or protected backup.

## Inverse-operation gate

`ADMIT(F^-1) = B AND P AND D AND V`

- **B — Bijectivity:** inverse exists over the declared domain.
- **P — Parameters:** all required constants, keys, masks, moduli and widths
  are preserved.
- **D — Dependencies:** operation order, lane/state dependencies and side
  information are preserved.
- **V — Verification:** independent round-trip verification succeeds.

All four gates must be literal true. Missing, unknown, sampled-only, or
conditional evidence cannot be silently promoted. If a transform is only
recoverable with retained side information, its domain and side-information
contract must be declared; it is not automatically a bijection on the
original domain.

## Mining and pool integration

`src/mining/governed_adapter.py` supplies opt-in `governed_mine` and
`governed_pool_admission` adapters. Both require source, purpose, explicit
consent, and explicit authorization. Mining profile identifiers remain
explicit and non-interchangeable. The existing SHA-256d, four-lane SHA-256,
and HCCGN consensus preimages and independent proof verifiers are unchanged.
The adapter records a CCPP receipt only after the underlying verifier accepts
the result. Pool admission still uses the existing issuer signature,
authenticated worker binding, active target resolver, proof verifier, and
nonce-range checks.

This is not a pool endpoint, coin-specific consensus adapter, wallet unlocker,
or claim of accepted network shares/rewards. Local proof verification and
network acceptance remain separate states.

## ADAM / GOD / SOS integration contract

- **ADAM:** Observe → Propose → Validate → Promote. CCPP authorization and
  evidence are inputs to Validate; CCPP does not self-promote policy.
- **GOD:** external signed decision and independently trusted policy evidence
  remain required where configured. A local CCPP receipt is not a GOD grant.
- **SOS:** only capability-scoped adapters may call CCPP; virtual filesystem
  access and host OS isolation remain separate controls.
- **GAIA/NEXUS memory:** ingest only authorized exports or connected-source
  records. CCPP does not bypass provider authorization or claim account-wide
  chat-history access.
- **TDOC / orchestrator / sentinel:** future adapters must call the same policy
  API and preserve source lineage; their registration does not imply runtime
  integration today.

## API

- `CCPPContext`: source, purpose, classification, consent, authorization,
  byte cap, segment cap, optional stable object ID.
- `encrypt_object(payload, context, key)`: AES-GCM segmented envelope.
- `decrypt_object(envelope, key)`: authenticated reconstruction.
- `evaluate_inverse_admission(evidence)`: B/P/D/V fail-closed decision.
- `append_policy_receipt(path, event)`: append-only hash-chained receipt.
- `verify_policy_ledger(path)`: full local chain audit.
- `governed_mine(...)`: CCPP-gated unified miner adapter.
- `governed_pool_admission(...)`: CCPP-gated existing pool proof admission.

## Verification and promotion gates

Run:

```bash
python -m unittest tests.test_cryptic_computation_policy -v
python -m unittest tests.test_unified_mining_engine tests.test_pool_admission tests.test_pool_service -v
```

Before production promotion, add concurrency/crash-injection tests for the
ledger, key rotation and custody integration, cross-process lock tests on
supported OSes, fuzzing of envelope parsing, independent cryptographic review,
and live integration evidence for each registered adapter. This branch has
not been merged or production-deployed.
