# GAIA–NEXUS Hyperlink Mesh (HNM)
## Unification Architecture v1.0.0

**Status:** architecture baseline proposed on an isolated feature branch  
**Canonical integration host:** `Azazeleous/CRYPTIC`  
**Existing transport:** `nexus-mesh/2` GitHub repository-dispatch events  
**Promotion doctrine:** ADAM gates; the Creed of Admittance

## 1. Mission

Unite independently operated GAIA, NEXUS, CRYPTIC, AXS, computational, device, and ledger projects through a typed hyperlink graph and capability-aware adapters. A hyperlink is a stable reference to a repository, module, service, manifest, event, artifact, or receipt, plus typed relationships and provenance.

The mesh is an interoperability fabric, not a monolithic rewrite. Each project retains its repository, history, deployment, data ownership, and ability to operate when another node is unavailable.

## 2. What exists today

The CRYPTIC repository already contains:
- `config/nexus-project-scope.json`, identifying the mesh publisher and configured public/private dispatch targets.
- `.github/workflows/nexus-mesh.yml`, publishing `nexus-mesh/2` events after successful CRYPTIC CI or manual dispatch.
- `docs/NEXUS_MESH_WORKFLOW_V1.md`, an older contract document whose status and event description are now stale relative to the v2 sender.
- `nexus-mesh-receive.yml` receiver workflows in several registered repositories. This inspection directly fetched and confirmed the receiver implementation in `machackabook/NEXUS`, `NexusCryptic/NEXUS_Protocol`, and `NexusCryptic/The-Ledger`.

The current sender carries source repository, commit, workflow-run metadata, timestamp, beat, a deterministic 625-node lattice address, SHA-256 integrity digest, and FNV-1a-32 diagnostic fingerprint. Receivers validate and publish receipt artifacts. This is a reliable event-notification foundation; it is **not yet capability negotiation, remote function invocation, shared storage, code synchronization, or automatic merging**.

The existing scope file lists 18 public targets and 6 private repository IDs. The connected GitHub inventory also exposed additional repositories not currently present in that dispatch scope, including `IAMCrypticNexus/QuantumFramework` and `IAMCrypticNexus/Gaia_The_Nexus_Generation`. The inventory is intentionally not declared complete: one account listing was capped at 100 repositories on the first page, and the remaining pages have not been audited.

## 3. Unified topology

```text
                         GAIA OBSERVABILITY
                   health · lineage · graph view
                                |
                                v
 NODES <----> ADAPTERS <----> NEXUS CONTROL PLANE <----> POLICY / REGISTRY
  |              |                    |
  |              |                    +---- route planner / retry queue
  |              |                    +---- event and capability catalog
  |              |                    +---- identity / permission checks
  |              |
  +-- CRYPTIC ---+-- source-grounded runtime / evidence / adapters
  +-- AXS -------+-- language front end / canonical IR / execution routing
  +-- COMPUTE ---+-- graph / geometry / four-lane / reversible transforms
  +-- LEDGER ----+-- append-only receipts / provenance / recovery
  +-- DEVICE ----+-- enrollment / health / authorized service endpoints
                                |
                                v
                         ADAM PROOF GATES
             authorization · capacity · verification
                    boundary · provenance/privacy
                                |
                                v
                     PROMOTION / MERGE DECISION
                 reviewed PR only; never implicit
```

### Plane separation

- **Control plane:** node enrollment, manifests, identity, capability grants, policy, route plans, compatibility, health, and audit.
- **Data plane:** bounded events, computation requests, results, artifacts, and receipts.
- **Evidence plane:** provenance, hashes, signatures, test results, approvals, and immutable ledger references.

Data-plane messages cannot silently change control-plane permissions or policy.

## 4. Core node roles

| System | Mesh responsibility | Boundary |
|---|---|---|
| GAIA | Observe system state, visualize graph topology, correlate health and lineage | Observation does not grant execution rights |
| NEXUS | Discover nodes, plan routes, coordinate event delivery and recovery | A node outage must not disable unrelated nodes |
| ADAM | Independently evaluate evidence and promotion gates | No green parent can conceal a failed child |
| CRYPTIC | Canonical source-grounded runtime, verification and extension boundaries | Claims track measured implementation status |
| AXS / HCCGN | Parse native languages and normalize to a versioned intermediate representation | Preserve source text and native semantics |
| Computational engines | Expose graph, geometry, arithmetic, four-lane, and transform capabilities | Mathematical reversibility is not cryptographic hash inversion |
| Ledger | Persist event, computation, verification, and merge receipts | No persistence claim without provider confirmation |
| Device mesh | Register enrolled devices and authorized endpoints | No ambient device or network access |

## 5. Hyperlink graph model

The graph contains typed nodes:
- `repository`, `module`, `service`, `device`, `capability`, `event`, `artifact`, `receipt`, `deployment`.

Edges are typed:
- `contains`, `implements`, `depends_on`, `publishes`, `receives`, `provides`, `verifies`, `supersedes`, `deployed_as`.

Every node has a stable ID, canonical URI where one exists, owner, version or revision where applicable, lifecycle state, provenance, and last independently verified timestamp. Every edge has source, target, relation, evidence reference, and status. Unknown fields remain unknown; they are not inferred from repository names.

A repository hyperlink is a locator, not a service endpoint. An endpoint becomes routable only after an owner-controlled manifest declares it and health, authentication, permission, and compatibility checks pass.

## 6. Capability manifest contract

Each node publishes a versioned manifest conforming to `schemas/hyperlink-mesh-node-manifest-v1.schema.json`. It declares:
- Stable node and repository identity.
- Module/API/schema versions.
- Capabilities with input/output media types and permission scopes.
- Dependencies and compatibility ranges.
- Endpoint declarations (optional; absent until real endpoints are configured).
- Authentication requirements and owner-controlled trust policy.
- Health and lifecycle state.
- Integrity metadata generated from actual artifacts.
- Evidence references and verification status.

The registry in `config/hyperlink-mesh-registry-v1.json` distinguishes dispatch configuration, receiver-code inspection, runtime delivery, capability exchange, and merge status. These are separate facts.

## 7. Route lifecycle

`DISCOVER → IDENTIFY → FETCH MANIFEST → VALIDATE → AUTHORIZE → PLAN → CONNECT → EXCHANGE → VERIFY → RECEIPT → RECORD`

1. Discover a candidate from the explicit repository inventory or an owner-supplied hyperlink.
2. Resolve its canonical identity and fetch its owner-controlled manifest.
3. Validate schema, version, integrity, provenance, and compatibility.
4. Check the caller's grant, requested capability, data classification, and resource envelope.
5. Select only an advertised endpoint with a compatible contract and healthy state.
6. Deliver an event/request with a unique `event_id`, `correlation_id`, idempotency key, deadline, and bounded payload.
7. Verify the receiver's signed or otherwise authenticated receipt and result contract.
8. Append the result and evidence to the ledger.
9. Retry transient failures with bounded exponential backoff; route exhausted work to a dead-letter queue. Preserve the original request and never silently duplicate non-idempotent operations.

A GitHub `repository_dispatch` acceptance is only a transport acceptance. It is not proof that a receiver ran, that a capability was executed, or that a result was integrated.

## 8. Event contract evolution

The existing `nexus-mesh/2` envelope remains a compatibility transport for repository lifecycle notifications. Do not silently reinterpret it.

The next capability-exchange event family must be separately versioned and include:
- `event_id`, `event_type`, `schema_version`, `occurred_at`.
- `source.node_id`, `source.repository`, `source.revision`.
- `correlation_id`, `causation_id`, `idempotency_key`.
- `capability_id`, `contract_version`, bounded input reference.
- `authorization.grant_id`, scopes, expiry, and audience.
- `integrity` and authenticated sender identity.
- Explicit delivery, execution, verification, and receipt states.

Do not place credentials, private repository names, private payloads, or secrets in public event payloads.

## 9. Security and network boundaries

- SHA-256 detects changes to the canonical event body; by itself it does not authenticate the sender.
- FNV-1a-32 is diagnostic only and never a security boundary.
- Capability exchange requires authenticated identity, audience binding, least-privilege grants, expiry, replay protection, and revocation.
- Tokens remain in owner-scoped secret stores; never serialize them into events, manifests, logs, or receipts.
- Network telemetry is limited to explicitly authorized interfaces and metadata. This architecture does not create a wildcard listener on `0.0.0.0`, intercept unrelated traffic, forward arbitrary dropped packets, or reroute third-party traffic.
- Device discovery is enrollment-based. No device is trusted solely because it is visible on a network.
- Untrusted extensions execute only within an independently verified sandbox and declared capability boundary.

## 10. Merge and evolution policy

Projects remain separate source-of-truth repositories. Integration proceeds through:
1. Read-only inventory and source inspection.
2. A proposal with exact source and target revisions.
3. Adapter or contract implementation in an isolated branch.
4. Unit, schema, compatibility, security, and integration tests.
5. ADAM gate evaluation for every changed function and branch.
6. A reviewable pull request in the owning repository.
7. Explicit owner approval and merge.
8. Post-merge CI and independent runtime receipt.

No cross-repository code merge is inferred from event delivery. No repository is overwritten, force-pushed, or made a compulsory runtime dependency.

## 11. ADAM admission and status

For every node, capability, function, event, and merge candidate:

`ADMIT(x) = A(x) ∧ C(x) ∧ V(x) ∧ B(x) ∧ P(x)`

- A — authorization
- C — capacity
- V — verification
- B — boundary
- P — provenance and privacy

Status vocabulary:
- `DISCOVERED`: repository or artifact located.
- `MANIFEST_PENDING`: owner manifest not yet inspected.
- `CONTRACT_VALIDATED`: schema and compatibility pass.
- `IMPLEMENTED`: code exists.
- `UNIT_TESTED`: relevant unit tests pass.
- `INTEGRATION_TESTED`: real connected components exchange and verify data.
- `PRODUCTION_VERIFIED`: deployed behavior and receipts prove the claim.
- `BLOCKED`: a required predicate failed.
- `UNKNOWN`: evidence is incomplete.

A parent inherits the strictest unresolved required-child state.

## 12. Implementation sequence

### Phase 0 — inventory and reconciliation
Reconcile the configured dispatch scope against all connected GitHub owners, pages, branches, default branches, visibility, existing receiver workflows, CI status, and repository purpose. Do not add newly discovered repositories to dispatch until their ownership and relevance are reviewed.

### Phase 1 — contracts and registry
Add the node-manifest schema, validated registry, and this architecture. Record existing `nexus-mesh/2` as a notification adapter. Resolve the stale v1 documentation in a separate reviewed change.

### Phase 2 — capability adapters
Implement read-only manifest discovery and capability negotiation. Begin with CRYPTIC, NEXUS, GAIA, and Ledger. No remote execution by default.

### Phase 3 — event exchange and receipts
Add authenticated, idempotent request/result envelopes, replay controls, bounded retry, dead-letter handling, and receiver receipts.

### Phase 4 — computational integration
Register graphing, geometry, four-lane computation, reversible transforms, AXS/AXIR, device health, and ledger functions as separately testable capabilities.

### Phase 5 — ADAM-gated merge and operations
Add conformance CI, per-node health, observability, recovery, reviewed PR automation, and deployment evidence.

## 13. Acceptance criteria

The architecture is not complete merely because files or links exist. Acceptance requires:
1. Every registered node has an owner, stable ID, lifecycle state, and provenance.
2. Every advertised capability has a versioned input/output contract and permission scope.
3. Every route validates identity, authorization, compatibility, and health.
4. Event delivery is idempotent and produces a receiver-side receipt.
5. A failed node does not stop independent nodes.
6. Every child function and branch has its own ADAM result.
7. No secret is exposed in manifests, events, logs, or artifacts.
8. Repository merges occur only through reviewed, owner-approved pull requests.
9. CI and integration evidence is linked to exact revisions.
10. Production status is claimed only after real deployment and runtime evidence.

## 14. Current blockers and honest status

- The existing sender's cross-repository delivery depends on owner-scoped Actions secrets. The workflow deliberately skips dispatch when no suitable token is configured.
- Existing receiver code publishes receipt-only artifacts; it does not exchange callable capabilities or merge code.
- The historical `docs/NEXUS_MESH_WORKFLOW_V1.md` describes v1 while the current sender and inspected receivers support v2. Reconcile this documentation before calling the protocol documentation current.
- The connected repository inventory is partial. The Machackabook listing returned 100 entries on its first page; pagination remains.
- The GitHub-connected Crypticmetaverse account returned no accessible repositories.
- No live end-to-end dispatch, capability invocation, or cross-project production integration is claimed by this architecture commit.

**Governing rule:** Preserve every project's lineage. Connect by explicit contracts. Admit only independently verified capabilities. Merge only after ADAM gates and owner approval.
