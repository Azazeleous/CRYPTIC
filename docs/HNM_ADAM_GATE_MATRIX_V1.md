# HNM ADAM Gate Matrix v1

## Operating rule

Repository presence and manifest merge establish identity only. They do not authorize callable capabilities or remote execution. All capability routing remains deny-by-default.

## ADAM predicates

`ADMIT(x) = A(x) AND C(x) AND V(x) AND B(x) AND P(x)`

| Gate | Required evidence |
|---|---|
| Authorization | Repository owner approval, principal identity, explicit capability grant, and target scope |
| Capacity | Bounded request size, concurrency, rate, timeout, retry budget, and resource ceiling |
| Verification | Manifest/schema validation, pinned source revision, tests, signature/integrity verification, and independent receiver receipt |
| Boundary | No arbitrary code execution, no secret propagation, least privilege, sandbox boundary, and explicit network policy |
| Provenance/privacy | Source repository, commit, manifest digest, event ID, receipt ID, timestamps, retention policy, and data minimization |

Missing, false, stale, or unverifiable evidence is DENY.

## Repository node status

| Node | Manifest state | Verification | Callable capabilities |
|---|---|---|---|
| Azazeleous/CRYPTIC | Canonical HNM control plane merged | Post-merge CI passed | Metadata-only route resolver; no remote invocation |
| machackabook/NEXUS | Manifest merged | Manual schema validation; Actions runner unavailable | None |
| NexusCryptic/NEXUS_Protocol | Manifest merged | Dedicated HNM manifest CI passed | None |
| NexusCryptic/The-Ledger | Manifest merged | Dedicated HNM manifest CI passed | None |
| Azazeleous/Cryptic-Core-Computation | Manifest merged | Dedicated HNM manifest CI passed | None |
| IAMCrypticNexus/QuantumFramework | Manifest merged | Dedicated HNM manifest CI passed | None |
| IAMCrypticNexus/Gaia_The_Nexus_Generation | Manifest merged | Dedicated HNM manifest CI passed | None |

All six node manifests remain `lifecycle=discovered`, `verification=unknown`, with empty capabilities and endpoints. They are identity registrations, not runtime activation.

## Cloudflare edge runtime

- Worker: `gaia-nexus-hyperlink-mesh`
- Version: `1.0.2`, deployed with 100% traffic assignment.
- workers.dev exposure enabled; preview URLs disabled.
- Cloudflare API read-back confirmed service bindings to the capability gateway, message bus, and SOS mesh.
- Read-only endpoints expose health, registry, nodes, graph, and sanitized upstream status.
- External health, registry, and all three upstream smoke probes passed in GitHub Actions run `51247055643`.

## CI evidence

- CRYPTIC HNM control-plane PR passed all five workflows before merge.
- CRYPTIC main post-merge CI passed for the control-plane baseline.
- Edge-runtime source PR #77 passed all five PR workflows before merge, including Node syntax validation and Linux/Windows checks; post-merge main CI also passed for edge validation, production-gate contracts, I/O-KOMPRESS, and CRYPTIC CI.
- Five child repository manifest PRs passed their dedicated HNM manifest-validation workflows.
- NEXUS manifest PR merged after manual schema validation because GitHub could not provision a runner for its Actions jobs; this exception does not certify NEXUS application CI.

## Still blocked

- External smoke checks for the Cloudflare edge Worker and its upstream service bindings.
- NEXUS Actions runner availability and full repository CI.
- Complete technical inventory and private repository/project reconciliation.
- Per-capability input/output schemas, version ranges, permissions, and dependencies.
- Authenticated capability exchange, replay protection, bounded retries, receiver receipts, and independent receipt verification.
- Live cross-repository end-to-end delivery and per-node ADAM evidence.
- Deployment targets and owner approvals for each executable project component.

The read-only HNM edge service is deployed and smoke-verified; no repository node or full capability network is marked `PRODUCTION_VERIFIED` by this matrix.


## Security finding blocking dispatch

Source inspection found that the existing capability gateway and message bus token-mint routes rely on an allowed `Origin` header. Origin is caller-controlled by non-browser clients and is not workload authentication. HNM therefore uses service bindings only for read-only status probes and does not mint tokens, publish messages, submit envelopes, or invoke capabilities. Additive service authentication, principal-bound scopes, replay protection, and independent signed receipts are mandatory before dispatch can be enabled. See `docs/HNM_SECURITY_FINDINGS_V1.md`.
