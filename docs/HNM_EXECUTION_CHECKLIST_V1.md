# HNM Execution Checklist v1

## Completed and evidenced

- [x] HNM v1 architecture, node schema, registry, and legacy transport reconciliation merged to CRYPTIC main.
- [x] Python control-plane primitives: strict manifest validation, ADAM five-gate default-deny, metadata-only route resolution, canonical SHA-256 idempotency.
- [x] HNM Python unit tests and schema validation passed in GitHub Actions.
- [x] CRYPTIC main merge commit `63e0e083073a7beb41bd03024e0a48370d842607` verified.
- [x] Post-merge main CI passed for the HNM control-plane baseline.
- [x] Six repository node identity manifests merged: NEXUS, NEXUS_Protocol, The-Ledger, Cryptic-Core-Computation, QuantumFramework, Gaia_The_Nexus_Generation.
- [x] Five child repositories passed dedicated HNM manifest-validation workflows.
- [x] NEXUS manifest manually validated against the pinned schema and merged; its GitHub Actions jobs could not acquire hosted runners (runner_id 0, no steps). NEXUS application CI runner issue remains open.
- [x] Cloudflare Worker `gaia-nexus-hyperlink-mesh` deployed as v1.0.2 with 100% traffic assignment and workers.dev enabled.
- [x] Cloudflare API read-back confirmed v1.0.2 deployment ID, worker version ID, three service bindings, and workers.dev enabled.
- [x] Existing Cloudflare Workers and route inventory inspected; no existing production route or secret was modified.
- [x] HNM edge-runtime source PR #77 merged after all five PR workflows passed.
- [x] HNM edge v1.0.2 smoke workflow passed health, registry, and all three upstream probes.
- [x] Post-merge main CI for v1.0.2 passed all six workflows: production smoke, upstream health, edge syntax, I/O-KOMPRESS, CRYPTIC CI, and production-gate contracts.

## Active / blocked

- [x] External smoke checks passed for `/health`, `/v1/registry`, and `/v1/upstream/status` on HNM Worker v1.0.2.
- [x] All three upstream health probes passed: capability gateway, message bus, and SOS mesh.
- [x] Post-merge main CI for edge-runtime source PR #77 passed: edge syntax validation, production-gate contracts, I/O-KOMPRESS conformance, and CRYPTIC CI.
- [ ] Restore NEXUS GitHub Actions runner availability and rerun full repository CI.

## Remaining integration milestones

- [ ] Complete paginated repository and project inventory, including inaccessible/private scopes and project ownership reconciliation.
- [ ] Inspect each registered repository's real API and dependency contracts before advertising callable capabilities.
- [ ] Define per-capability request/response schemas, API compatibility, permissions, limits, and data classification.
- [ ] Remediate the Origin-only token-mint boundary in the existing gateway and bus; Origin is not workload authentication. Add Access service tokens, mTLS, or a rotated secret-backed service identity before HNM can dispatch.
- [ ] Implement authenticated capability exchange, replay protection, idempotent event delivery, bounded retries, dead-letter handling, and signed receiver receipts.
- [ ] Add independent receipt verification and immutable provenance records.
- [ ] Run authorized cross-repository end-to-end delivery tests and capture evidence.
- [ ] Capture all five ADAM predicates per node and per capability: authorization, capacity, verification, boundary, provenance/privacy.
- [ ] Add production deployment targets only where the owning repository has a verified runtime and explicit owner approval.
- [ ] Verify deployment records, live health, telemetry, failure recovery, rollback, and revocation before any node is marked `PRODUCTION_VERIFIED`.

## Promotion policy

A merged repository manifest means identity registration only. A deployed Cloudflare Worker means that a runtime deployment exists. Neither state proves that all project capabilities are integrated or production verified.

`PRODUCTION_VERIFIED` requires successful tests, authenticated end-to-end execution, independent receipts, all five ADAM gates, live health, and rollback evidence.
