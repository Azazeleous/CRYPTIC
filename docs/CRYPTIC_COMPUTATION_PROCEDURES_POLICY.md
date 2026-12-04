# Cryptic Computation Procedures and Policy (CCPP) v1

CCPP is the shared computation-admission and data-handling contract for CRYPTIC,
GAIA, NEXUS, ADAM, GOD-facing adapters, Atlas, memory services, mining workers,
and the Sovereign Operating System (SOS). It is a policy boundary, not a new
consensus algorithm and not a claim that every legacy entry point is already
forced through it.

## Lifecycle

Identify → Authenticate → Classify → Record Provenance → Bound → Segment →
Protect → Compute → Independently Verify → Receipt → Ledger.

The caller supplies trusted identity, capabilities, source, scope, and quotas.
CCPP does not infer authentication from a username or grant capabilities.
Missing, malformed, unknown, or over-budget evidence is HELD.

## Universal computation gates

evaluate_computation checks IDENTITY, CAPABILITY, SCOPE, PROVENANCE,
RESOURCE_BOUNDS, ALGORITHM, CLASSIFICATION, and EGRESS. Output classification
cannot be downgraded. Non-public data cannot leave its trust boundary without
an explicit export capability. Mining accepts only registered, versioned
profiles. finalize_computation adds RESULT_VERIFICATION and
VERIFICATION_EVIDENCE; both must pass before a result is admitted.

## Reversible-operation admission

The inverse rule is exactly:

    ADMIT(F^-1) = B AND P AND D AND V

- B: bijectivity is proven over the declared domain and codomain.
- P: constants, keys, masks, moduli, rotations, and all parameters are preserved.
- D: operation order, lane dependencies, and state relationships are preserved.
- V: independent round-trip verification has a verifier identity, receipt ID,
  and at least one tested case.

All four must be exactly true. Conditional recovery requiring side information
must declare it and its domain; it is not silently called a bijection.
This rule concerns reversible transforms, not SHA-256 or SHA-256d preimages.

## Segmentation and encryption

segment_bytes produces contiguous offsets, per-segment SHA-256 digests, and a
whole-object digest. Limits: 64 MiB input, 4 MiB segment, 4096 segments.
seal_bytes/open_bytes use AES-256-GCM via the optional cryptography dependency.
Each segment has a fresh 96-bit nonce and authenticated metadata (object ID,
key ID, classification, whole digest, index, offset, length). Decryption
authenticates each segment and verifies the reconstructed object.

The caller supplies a 32-byte key from an OS keystore, KMS, HSM, or approved
key provider. CCPP never persists key material. AES-GCM is conventional
authenticated encryption, not post-quantum encryption. Metadata such as size
and classification remains visible.

Install optional encryption support:

    python -m pip install -r requirements-ccpp.txt

## Miner and pool-service integration

Use CCPPMiningAdapter as the entry point around UnifiedMiningEngine. It
authorizes and bounds the request before execution, then requires the engine's
independent proof verifier to return verified=True. The CCPP decision is
attached to the mining receipt. When a ledger callback is configured, a valid
64-character record hash is required before reporting the policy receipt as
committed.

For a pool service, call adapter.submit_share(coordinator, submission,
authenticated_worker_id=...). The worker identity must originate from trusted
transport/middleware, not a submitted field or HTTP header. The existing pool
coordinator still performs signed-job, assignment, target, proof, rate-limit,
and share-ledger checks. CCPP supplements; it does not replace them.

## SOS, Atlas, memory, ingestion

CCPPGuard.execute is the shared wrapper for a bounded SOS command, Atlas
operation, memory ingest, index operation, or other callback. It requires raw
input bytes, a trusted context provider, an execution callback, and an
independent result verifier. The callback is not invoked if preflight policy
is held; failed postflight verification is held.

This package provides the common policy and adapter interfaces. It does not
silently patch every historical entry point. Production rollout must route
external and privileged calls through these adapters and restrict direct
bypass paths. Until that migration is complete, direct legacy calls must not
be described as CCPP-enforced.

## Ledger and promotion

append_receipt writes a cryptic.ccpp.receipt event through an injected
append-only ledger callback. The callback must return a valid record hash.
Receipts contain digests and evidence identifiers, never raw data, secrets,
wallet seeds, or encryption keys. An internal hash chain is not an external
trust anchor or WORM guarantee without independent anchoring and durability.

Promotion follows ADAM: Observe → Propose → Validate → Promote. Shadow-mode
evidence and independent tests precede production enforcement.
