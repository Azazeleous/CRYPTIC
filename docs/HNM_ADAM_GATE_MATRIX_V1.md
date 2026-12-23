# HNM ADAM Gate Matrix v1

## Operating rule

A repository's presence in this matrix is discovery, not authorization. A node cannot become callable by appearing in a registry or manifest. All route resolution is deny-by-default and the current HNM route resolver is metadata-only.

```
DISCOVERED
   |
   v
MANIFEST REVIEW --> CONTRACT VALIDATION --> OWNER APPROVAL
   |                     |                      |
   +---------------------+----------------------+
                         v
                 ADAM FIVE-GATE CHECK
                         |
              +----------+----------+
              |                     |
             DENY                  ADMIT
              |                     |
          QUARANTINE          INTEGRATION TEST
                                    |
                              RECEIPT VERIFY
                                    |
                              OWNER PR REVIEW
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

## Current node states

| Node | Evidence | State | Callable capabilities |
|---|---|---|---|
| Azazeleous/CRYPTIC | HNM schema/runtime CI passes on `29ccab08d108ceb988629377a83d2f9faf397bbd` | Implemented; unit-tested; metadata route resolver only | None exposed by HNM |
| machackabook/NEXUS | Receiver workflow inspected; manifest PR #19 | Discovered; receipt-only transport | None |
| NexusCryptic/NEXUS_Protocol | Receiver workflow inspected; manifest PR #4 | Discovered; receipt-only transport | None |
| NexusCryptic/The-Ledger | Receiver workflow inspected; manifest PR #12 | Discovered; receipt-only transport | None |
| Azazeleous/Cryptic-Core-Computation | README and package metadata inspected; manifest PR #1 | Discovered; capability contracts pending | None |
| IAMCrypticNexus/QuantumFramework | README and repository tree inspected; manifest PR #1 | Discovered; Wolfram paclet, no HNM adapter | None |
| IAMCrypticNexus/Gaia_The_Nexus_Generation | README and tree inspected; manifest PR #1 | Discovered; technical inventory incomplete | None |

## Verified CI evidence

On HNM branch head `29ccab08d108ceb988629377a83d2f9faf397bbd`, all five workflow runs passed:
- Hyperlink Mesh contract validation
- CRYPTIC CI (Linux and Windows)
- CRYPTIC production-gate contracts (Linux and Windows)
- Mining engine tests
- GAIA local trophy mining

The HNM workflow validated the Draft 2020-12 manifest schema, ran the focused unit tests, and compiled the module and tests.

## Still blocked

- Complete technical inventory of every discovered repository and project artifact.
- Owner review and merge of each node-manifest PR.
- Per-capability input/output schemas, version ranges, permissions, and dependency contracts.
- Authenticated capability exchange and replay-safe transport.
- Live end-to-end delivery and receiver artifact receipts.
- Capacity, failure isolation, recovery, observability, and revocation evidence.
- Independent ADAM evidence for every node and capability.
- Production deployment and post-deployment verification.

The current sender's target list and secrets were not changed. No live dispatch or production integration is claimed.
