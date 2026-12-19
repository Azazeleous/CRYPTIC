# Crystalline-Diamond / Molten-Platinum Security Topology

**Status:** PROPOSED ARCHITECTURE / NOT YET RUNTIME-ENFORCED  
**Architecture family:** CRYPTIC · GAIA · NEXUS · ADAM  
**Scope:** Dual-loop admission, independent verification, controlled transformation, and externally anchored checkpoints.

## 1. Security objective

Crystalline-Diamond and Molten-Platinum define a real security architecture only when their boundaries are implemented as enforceable controls, their evidence is independently verified, and their checkpoints are externally anchored. Diagram labels and successful local tests are not security evidence by themselves.

The topology has four nodes, two closed verification loops, a non-reducible overlap, and a central admission gate:

```text
[NODE_ALPHA:/dir/0]══►[NODE_BETA:/dir/1]
         [NODE_GAMMA:/dir/2]══►[NODE_DELTA:/dir/3]
          ▲   ╲                 ╱   │
          │    ╲  PIE LOOP 1   ╱    ▼
          │     ╲   (360°)    ╱     │
          │      ╳═══════════╳══════╪═════════════════════════╪══════╳═══════════╳
          │     ╱   OVERLAP   ╲     │   [CENTER MASS SPEAR]   │     ╱   OVERLAP   ╲
          │    ╱  (NON-REDUC.) ╲    ▼       ›»»◈««‹           │    ╱  (NON-REDUC.) ╲
[CHAIN_LNK_F]◄══[CHAIN_LNK_B]         [ARRAY_MAP_STR]◄══[HTTPDFS_MOUNT]
```

The drawing is a logical topology, not a claim that physical network routes or independent trust domains already exist.

## 2. Named components and responsibilities

### Loop 1 — source and lineage integrity

- **NODE_ALPHA (/dir/0):** untrusted candidate intake. Captures the exact source revision, origin, parent checkpoint, and submission identity. No candidate code executes here.
- **NODE_BETA (/dir/1):** deterministic normalization and inspection. Produces canonical manifests, per-object digests, dependency inventory, and reproducible inspection evidence.
- **CHAIN_LNK_B / CHAIN_LNK_F:** paired forward and reverse lineage checks. The forward path records ordered transitions; the reverse path independently reconstructs and verifies the expected predecessor state. Reverse traversal alone is not proof of an inverse.
- **Loop 1 pass condition:** source bytes, canonical manifest, dependency closure, lineage, and reconstruction residual all match the declared policy.

### Loop 2 — environment and storage-state integrity

- **NODE_GAMMA (/dir/2):** isolated environment profile and runtime preflight. Captures OS/runtime identity, policy-relevant configuration, mount options, and measured resource boundaries.
- **NODE_DELTA (/dir/3):** controlled state inspection and post-operation verification. Confirms that the observed state matches the authorized transition and that no unapproved side effect occurred.
- **HTTPDFS_MOUNT:** constrained virtual-filesystem boundary. Defaults to read-only, least privilege, authenticated transport, bounded paths, and explicit operation scopes. PUT, DELETE, writable mounts, and host-wide binds remain disabled unless separately authorized.
- **ARRAY_MAP_STR:** deterministic mapping of logical objects to storage objects and back. Records object identity, offsets/ranges, lengths, digests, and mapping version.
- **Loop 2 pass condition:** environment manifest, mount policy, object map, access log, and post-operation state all match the declared policy.

### Center Mass Spear — ADAM admission gate

The central ›»»◈««‹ is an AND-gated decision boundary, not a shortcut or a majority vote.

```text
ALLOW =
    LOOP_1_PASS
  AND LOOP_2_PASS
  AND POLICY_SIGNATURE_VALID
  AND POLICY_CURRENT_AND_NOT_REVOKED
  AND CANDIDATE_DIGEST_MATCH
  AND ENVIRONMENT_MANIFEST_MATCH
  AND EVIDENCE_COMPLETE
  AND CAPABILITIES_WITHIN_SCOPE
  AND REPLAY_CHECK_PASS
  AND CHECKPOINT_ANCHOR_VALID
```

Any missing, ambiguous, stale, mismatched, or unverifiable input produces DENY or QUARANTINE. One loop cannot compensate for failure in the other. No node may self-approve its own evidence.

## 3. Material stages

- **Molten-Platinum** is the controlled transformation and execution chamber. It accepts only a candidate with a valid ADAM authorization scoped to the exact candidate digest, environment profile, operation, and time window. It runs in an isolated, resource-bounded environment and emits before/after manifests and an execution receipt.
- **Crystalline-Diamond** is the integrity-certification boundary. It independently checks the transformation receipt, both loop results, policy decision, artifact digests, and checkpoint ancestry. It produces a signed checkpoint candidate only after all checks pass.
- **CRYPT** is the protected registry. It admits only a Crystalline-Diamond checkpoint whose signature, ancestry, revocation state, and external anchor have been independently verified.

Molten-Platinum does not confer trust merely by completing a transformation. Crystalline-Diamond does not confer authorization merely by observing matching hashes. ADAM authorization and independent verification remain separate requirements.

## 4. Non-reducibility and trust separation

The two loops must be independently meaningful. To claim independent verification in production:

1. Separate credentials and trust roots must protect the loop operators.
2. At least one verifier must be outside the administrative control of the component that produced the candidate.
3. The two loops must consume the same immutable candidate identity but derive their evidence through distinct checks.
4. A single compromised node, credential, or storage location must not be able to forge both loop results.
5. The central gate must verify signed evidence itself; it must not trust a caller-provided PASS flag.
6. All state transitions must be append-only and linked to the exact parent checkpoint.

If both loops run under one credential, one process, one mutable database, or one administrator-controlled signing key, the architecture must report that independence is not established.

## 5. Anchored checkpoint format

Each checkpoint commits to:

- checkpoint schema and version;
- parent checkpoint digest and sequence number;
- candidate and resulting artifact digests;
- source and environment manifest digests;
- policy digest and signed ADAM decision reference;
- Loop 1 and Loop 2 evidence references and verifier identities;
- transformation receipt and capability scope;
- creation and expiry times;
- signing key identifier and signature;
- external anchor provider, receipt identifier, inclusion proof, and observed anchor time.

A Merkle root proves inclusion relative to that root; it does not prove authorization, signer identity, or that the root was externally published. Those properties require separate signature and anchor verification.

Checkpoint sequence numbers must be monotonic within the declared lineage. Parent mismatch, duplicate sequence, replayed decision, revoked key, invalid signature, missing external receipt, or inconsistent timestamps blocks promotion.

## 6. Failure handling

Allowed outcomes:

- PASS: all checks for the relevant loop or gate succeeded.
- DENY: a policy rule explicitly disallows the operation.
- QUARANTINE: evidence is missing, ambiguous, stale, or cannot be independently verified.
- REVOKED: a previously valid authorization or checkpoint is no longer accepted.

Failures preserve their evidence and receipt. They do not erase history, silently retry with broader permissions, or fall back to an unverified path.

## 7. Minimum verification matrix

| Test | Expected result |
|---|---|
| Valid candidate, both loops pass, valid ADAM decision, valid anchor | Eligible for CRYPT admission |
| Loop 1 passes; Loop 2 fails | DENY / QUARANTINE |
| Loop 2 passes; Loop 1 fails | DENY / QUARANTINE |
| Both loops report pass but one evidence signature is invalid | DENY |
| Candidate digest differs from authorized digest | DENY |
| Environment manifest differs from authorized profile | DENY |
| Missing evidence reference or verifier identity | QUARANTINE |
| Expired or revoked policy/signing key | DENY |
| Replayed decision or non-monotonic checkpoint sequence | DENY |
| Merkle proof valid but external anchor absent | QUARANTINE |
| HTTPDFS write attempted without explicit write capability | DENY |
| One node attempts to approve its own evidence | DENY |

## 8. Implementation sequence

1. Freeze the v2 decision and checkpoint serialization/canonicalization profiles.
2. Implement independent Loop 1 and Loop 2 evidence producers and verifiers.
3. Implement the ADAM evaluator with default-deny semantics and exact digest/scope binding.
4. Implement Molten-Platinum as an isolated, capability-limited transformation runner.
5. Implement Crystalline-Diamond checkpoint assembly and independent verification.
6. Integrate an external append-only transparency anchor and retain verifiable receipts.
7. Implement CRYPT registry admission only after the above evidence gates pass.
8. Add fault injection, replay, revocation, credential-separation, storage tamper, and recovery tests.

## 9. Current implementation boundary

This document defines the intended security contract. It does not assert that the four nodes, isolated runner, independent trust domains, external transparency anchor, or production admission service already exist. No production checkpoint is claimed by this document. The architecture remains PROPOSED until the implementation and verification matrix are evidenced in the repository and a real external anchor receipt is independently checked.

## 10. Governing invariants

- **Boundary:** Nothing executes beyond its authorization scope or time window.
- **Capacity:** Nothing claims capacity without measurement.
- **Correctness:** Nothing claims correctness without verification.
- **Continuity:** Every accepted checkpoint names and verifies its parent; history is not rewritten.

---

**The Architect / Nexus / Cryptic News LLC / Project: The Nexus Generation: GaiaSSoul / SERIES: The Nexus of Gaia / ID: 137451921129154222|040592|433855274**
