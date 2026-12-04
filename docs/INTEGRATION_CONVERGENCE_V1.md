# CRYPTIC Integration Convergence v1

Status: DISCOVERY CATALOG COMMITTED TO REVIEW BRANCH; NO SOURCE REPOSITORIES MODIFIED BY THIS CHANGE.

## Objective
Unify the discovered Nexus / GAIA / Cryptic portfolio through stable contracts and adapters while retaining each repository as the authority for its own implementation until a reviewed migration is accepted.

## Architecture
```
PUBLIC PAGES (read-only evidence surface)
        |
BLUE-LINE (SSE/WebSocket projection; no write authority)
        |
CRYPTIC API / COMMUNICATION ENVELOPES
        |
SYNAPSE ROUTER + CAPABILITY BROKER
        |
ADAM EVIDENCE / PROVENANCE GATES
        |
ORACLE COORDINATE DRIVER (KW-ORACLE/1)
        |
GOLDEN ATLAS INGEST -> PARSE -> CLASSIFY -> HASH
        |
ISOLATED SANDBOX / TEST RUNNERS
   |       |       |       |
Wolfram  unit   property  static/security
         tests   tests    analysis
        |
FORGE PROPOSAL -> branch -> CI -> review -> promotion
        |
append-only ledger + Cloudflare evidence services (if enabled)
```

## Integration rules
1. Read source at pinned commit; record exact blob SHA and license.
2. Keep canonical implementations in their current owner repositories until an adapter passes.
3. No bulk copy, delete, rename, force-push, or cross-repository overwrite.
4. Treat executable source as untrusted input: parse first, run only in isolated, network-denied sandboxes with resource/time limits.
5. Never ingest secrets, private keys, tokens, user data, .env files, keystores, or credential stores into models or public datasets.
6. Keep private repositories and public artifacts in separate trust domains.
7. Require tests + independent verifier for correctness; Wolfram is a mathematical checker, not a general source-code safety authority.
8. Oracle coordinates are reproducible experiment coordinates only; not entropy, keys, authentication, or timestamps.
9. Branch proposals may be automated; merges, allowlist expansion, production deployments and sensitive changes remain gated.
10. Blue-Line displays event state and evidence only; UI animation is not execution evidence.

## Phase plan
- P0 Inventory and provenance: repository tree, default branch, commit, file hashes, licenses, secret scan.
- P1 Contracts: Cryptic envelope, Oracle protocol, artifact envelope, verifier receipt, ADAM promotion packet.
- P2 Adapters: repo ingestion, model routing, Wolfram symbolic/numeric verification, CI test runner, Blue-Line events.
- P3 Research: Christoffel sparsity/equivalence, geodesic/RK4, phase-driven test scheduling, 4D transform/audio projection.
- P4 Forge: bounded patch proposal to isolated branches, CI, benchmark, adversarial retest, PR.
- P5 Operations: Cloudflare worker/storage/queue only after resource availability, least-privilege and cost checks.

## Current Cloudflare observation
The authenticated Cloudflare account was inspected read-only. Pages projects, Workers scripts, D1 databases, and Queues returned empty lists. R2 listing returned Cloudflare error 10042 indicating R2 must first be enabled in the dashboard. No Cloudflare resources were created or deployed in this phase.

## Current limits
The repository inventory is name/metadata/tree-level discovery. It is not a full source audit of every file. Large mixed repositories require bounded, type-aware ingestion and explicit secret/license filtering before model exposure.
