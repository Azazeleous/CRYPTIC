# HNM ADAM Gate Matrix v1

## Operating rule

Repository presence and manifest merge establish identity only. They do not authorize callable capabilities or remote execution. All capability routing remains deny-by-default.

```
DISCOVERED
   |
   v
MANIFEST VALIDATION --> OWNER-APPROVED MERGE
   |                         |
   +-------------------------+
              v
       ADAM FIVE-GATE CHECK
              |
      +-------+-------+
      |               |
     DENY            ADMIT
      |               |
 QUARANTINE      INTEGRATION TEST
                      |
                 RECEIPT VERIFY
                      |
                 OWNER REVIEW
                      |
                 POST-MERGE CI
                      |
                 RUNTIME PROOF
                      |
              PRODUCTION VERIFIED
```

## ADAM predicates

`ADMIT(x) = A(x) AND C(x) AND V(x) AND B(x) AND P(x)`

| Gate | Required evidence |
|---|---|
| Authorization | Repository owner approval, principal identity, explicit capability grant, and target scope |
| Capacity | Bounded request size, concurrency, rate, timeout, retry budget, and resource ceiling |
| Verification | Manifest/schema validation, pinned source revision, tests, signature/integrity verification, and independent receiver receipt |
| Boundary | No arbitrary code execution, no secret propagation, least privilege, sandbox boundary, and explicit network policy |
| Provenance/privacy | Source repository, commit, manifest digest, event ID, receipt ID, timestamps, retention policy, and data minimization |

Missing, false, stale, or unverifiable evidence is DENY. The parent node inherits the strictest required child state.

## Repository node status

| Node | Manifest state | Verification | Callable capabilities |
|---|---|---|---|
| Azazeleous/CRYPTIC | Canonical HNM control plane merged | Post-merge CI passed | Metadata-only route resolver; no remote invocation |
| machackabook/NEXUS | Manifest merged | Manual schema validation passed; Actions runner unavailable | None |
| NexusCryptic/NEXUS_Protocol | Manifest merged | Dedicated HNM manifest CI passed | None |
| NexusCryptic/The-Ledger | Manifest merged | Dedicated HNM manifest CI passed | None |
| Azazeleous/Cryptic-Core-Computation | Manifest merged | Dedicated HNM manifest CI passed | None |
| IAMCrypticNexus/QuantumFramework | Manifest merged | Dedicated HNM manifest CI passed | None |
| IAMCrypticNexus/Gaia_The_Nexus_Generation | Manifest merged | Dedicated HNM manifest CI passed | None |

All six node manifests remain `lifecycle=discovered`, `verification=unknown`, with empty capabilities and endpoints. They are identity registrations, not runtime activation.

## Cloudflare edge runtime

- Worker: `gaia-nexus-hyperlink-mesh`
- v1.0.0 deployed with 100% traffic assignment.
- Cloudflare API read-back confirmed service bindings to `cryptic-capability-gateway`, `cryptic-message-bus`, and `cryptic-sos-mesh`.
- Read-only endpoints expose health, registry, nodes, graph, and sanitized upstream status.
- v1.0.1 registry refresh is pending source PR and redeployment.
- External HTTP smoke checks and upstream response checks remain pending.

## CI evidence

- CRYPTIC HNM control-plane PR passed all five workflows before merge.
- CRYPTIC main post-merge CI passed: CRYPTIC CI, HNM contract validation, I/O-KOMPRESS conformance, and production-gate contracts.
- Five child repository manifest PRs passed their dedicated HNM manifest-validation workflows.
- NEXUS manifest PR merged only after manual schema validation because GitHub could not provision a runner for its Actions jobs; this exception is documented and does not certify NEXUS application CI.

## Still blocked

- External smoke checks for the Cloudflare edge Worker and its upstream service bindings.
- NEXUS Actions runner availability and full repository CI.
- Complete technical inventory and private repository/project reconciliation.
- Per-capability input/output schemas, version ranges, permissions, and dependencies.
- Authenticated capability exchange, replay protection, bounded retries, receiver receipts, and independent receipt verification.
- Live cross-repository end-to-end delivery and per-node ADAM evidence.
- Deployment targets and owner approvals for each executable project component.

No node is marked `PRODUCTION_VERIFIED` by this matrix.
