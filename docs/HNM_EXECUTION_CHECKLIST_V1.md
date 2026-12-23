# HNM Execution Checklist v1

## Completed and evidenced

- [x] HNM v1 architecture, node schema, registry, and legacy transport reconciliation merged to CRYPTIC main.
- [x] Python control-plane primitives: strict manifest validation, ADAM five-gate default-deny, metadata-only route resolution, canonical SHA-256 idempotency.
- [x] HNM Python unit tests and schema validation passed in GitHub Actions.
- [x] CRYPTIC main merge commit `63e0e083073a7beb41bd03024e0a48370d842607` verified by GitHub.
- [x] Post-merge main CI passed: CRYPTIC CI, HNM contract validation, I/O-KOMPRESS conformance, and production-gate contracts.
- [x] Five repository node manifests merged after their dedicated HNM manifest-validation workflows passed: NEXUS_Protocol, The-Ledger, Cryptic-Core-Computation, QuantumFramework, Gaia_The_Nexus_Generation.
- [x] Cloudflare Worker `gaia-nexus-hyperlink-mesh` deployed as v1.0.0 with 100% traffic assignment.
- [x] Cloudflare API read-back confirmed deployment ID, worker version ID, and service bindings to capability gateway, message bus, and SOS mesh.
- [x] Existing Cloudflare Workers and route inventory inspected; no existing production route or secret was modified.

## Active / blocked

- [ ] NEXUS node registration PR #19: blocked by failed HNM manifest-validation run and existing NEXUS workflows. Job records returned no step logs, so the failure cause is not yet established. Do not merge until the failed checks are diagnosed and pass.
- [ ] HNM edge-runtime source PR #77: dedicated Node syntax check passed; remaining CRYPTIC CI and production-gate workflow jobs must complete successfully before merge.
- [ ] Deploy the refreshed v1.0.1 Worker source after PR #77 merges; update the Cloudflare deployment receipt and registry to the merged source commit.
- [ ] Run external smoke checks against `/health`, `/v1/registry`, and `/v1/upstream/status`. Deployment API confirmation is not an HTTP health check.
- [ ] Record upstream health results for the capability gateway, message bus, and SOS mesh.

## Remaining integration milestones

- [ ] Complete paginated repository and project inventory, including inaccessible/private scopes and project ownership reconciliation.
- [ ] Inspect each registered repository's real API and dependency contracts before advertising any callable capability.
- [ ] Define per-capability request/response schemas, API compatibility, permissions, limits, and data classification.
- [ ] Implement authenticated capability exchange, replay protection, idempotent event delivery, bounded retries, dead-letter handling, and signed receiver receipts.
- [ ] Add independent receipt verification and immutable provenance records.
- [ ] Run authorized cross-repository end-to-end delivery tests and capture evidence.
- [ ] Capture all five ADAM predicates per node and per capability: authorization, capacity, verification, boundary, provenance/privacy.
- [ ] Add production deployment targets only where the owning repository has a verified runtime and explicit owner approval.
- [ ] Verify deployment records, live health, telemetry, failure recovery, rollback, and revocation before any node is marked `PRODUCTION_VERIFIED`.

## Promotion policy

A repository manifest being merged means only that the repository identity is registered. A Cloudflare Worker being deployed means only that the edge service has a deployment record. Neither state proves that all project capabilities are integrated or production verified.

`PRODUCTION_VERIFIED` requires successful tests, authenticated end-to-end execution, independent receipts, all five ADAM gates, live health, and rollback evidence.
