# NEXUS Mesh Transport Contract
## Legacy v1 compatibility and current v2 sender/receiver

**Current sender protocol:** `nexus-mesh/2`  
**Event type:** `nexus_mesh_update`  
**Canonical publisher:** `Azazeleous/CRYPTIC`  
**Current implementation status:** receiver code inspected in selected repositories; end-to-end delivery and capability exchange are not verified.

This document supersedes the earlier v1-only description. Protocol v1 remains accepted by legacy-compatible receivers, but the CRYPTIC sender currently emits v2.

## 1. Purpose and boundary

Connect related GAIA/NEXUS repositories through owner-scoped GitHub Actions events without making any repository depend on another repository's availability.

The current transport is a repository lifecycle notification and receipt mechanism. It is not remote function invocation, capability negotiation, source-code synchronization, a shared filesystem, or an automatic merge system.

## 2. Configured destination scope

The authoritative current dispatch list is `config/nexus-project-scope.json`:
- 18 public repository targets.
- 6 private repository IDs resolved at workflow runtime using owner-scoped credentials.

The registry is intentionally explicit. Repository discovery outside this scope does not automatically authorize dispatch. Newly discovered repositories require owner, purpose, visibility, and receiver review before enrollment.

## 3. Current v2 event envelope

Event type: `nexus_mesh_update`

The sender emits:
- `protocol`: `nexus-mesh/2`
- `source.repository`: source repository full name
- `source.commit`: source commit SHA
- `source.workflow_run_id`: originating workflow run ID
- `source.workflow_run_url`: originating workflow URL
- `observed_at`: UTC ISO-8601 timestamp
- `beat`: originating workflow run number
- `lattice`: deterministic 4D address using the 625-node `[-2,2]^4` lattice
- `integrity.sha256`: SHA-256 of the canonical event body before integrity fields
- `integrity.fnv1a32`: FNV-1a-32 diagnostic fingerprint of the same canonical event body

The lattice address is a deterministic routing coordinate only. It does not claim network topology, physical location, trust, or computational priority.

SHA-256 detects changes to the canonical body but does not authenticate the sender by itself. FNV-1a-32 is non-cryptographic and diagnostic only. Authentication currently depends on GitHub's repository-dispatch credential and receiver-side source allowlisting.

## 4. Legacy v1 compatibility

Protocol `nexus-mesh/1` used the same source/workflow metadata and integrity fields without the v2 lattice object. Receivers may accept v1 for compatibility, but new publisher implementations should emit v2 unless a documented migration requires otherwise.

Do not silently reinterpret v1 fields as v2 fields. Version selection must be explicit.

## 5. Sender behavior

1. The source repository completes its existing `CRYPTIC CI` workflow successfully, or an operator starts the mesh workflow manually.
2. The sender reads and validates `config/nexus-project-scope.json`.
3. It resolves public targets from the manifest and private targets by repository ID using the appropriate owner-scoped token.
4. It builds the v2 event envelope and integrity values.
5. Each target is attempted independently. One unavailable target does not cancel delivery attempts to other targets.
6. If no suitable mesh token is configured, cross-repository dispatch is skipped with a clear summary; local CI remains independent.
7. Dispatch acceptance is recorded separately from receiver execution.

## 6. Receiver behavior

The inspected `.github/workflows/nexus-mesh-receive.yml` implementation:
- Accepts v1 and v2.
- Validates the approved source, commit SHA, workflow metadata, timestamp, and v2 lattice derivation.
- Recomputes SHA-256 and FNV-1a-32.
- Publishes a `nexus-mesh-receipt/2` artifact.
- Does not modify source code or repository state.

The receiver implementation was directly fetched and inspected in:
- `machackabook/NEXUS`
- `NexusCryptic/NEXUS_Protocol`
- `NexusCryptic/The-Ledger`

Historical project records identify two additional receiver repositories. Their current receiver files and runtime status must be rechecked before counting them as currently verified.

## 7. Delivery states

Keep these states distinct:
- `configured`: repository appears in the scope manifest.
- `dispatch-skipped`: no suitable owner credential was available.
- `dispatch-accepted`: GitHub accepted the dispatch request.
- `receiver-executed`: a receiver workflow run exists.
- `receipt-published`: the receiver artifact exists and can be fetched.
- `capability-exchanged`: a separately versioned capability contract was negotiated and used.
- `integration-tested`: real producer and consumer behavior passed a defined test.
- `production-verified`: deployed behavior and independent evidence prove the claim.

A successful dispatch is not proof of receiver execution, artifact publication, capability execution, or production integration.

## 8. Non-captivity and security

- No target repository is a runtime dependency of CRYPTIC.
- No target is cloned, overwritten, merged, or granted write access by this workflow.
- Dispatch failure does not fail local CI.
- Credentials remain in owner-scoped GitHub Actions secrets and never enter event payloads.
- SHA-256 is integrity evidence, not sender authentication.
- FNV-1a-32 is diagnostic only.
- Code changes remain separate, reviewable commits in each owning repository.
- Cross-repository code merges require explicit reviewed pull requests and owner approval.

## 9. Activation requirements and open work

- Configure the required owner-scoped mesh dispatch secrets in CRYPTIC Actions. The workflow currently skips external dispatch when no suitable token exists.
- Capture a real sender run, receiver run, and published receipt for each target before claiming end-to-end delivery.
- Add a separately versioned capability-manifest exchange protocol; v2 repository notifications do not provide callable capabilities.
- Add replay/idempotency controls and authenticated result receipts before enabling remote execution.
- Reconcile the connected repository inventory and pagination before claiming complete coverage.

## 10. Relationship to the Hyperlink Mesh

The broader GAIA–NEXUS Hyperlink Mesh architecture is specified in `docs/HYPERLINK_MESH_UNIFICATION_V1.md`, with its node manifest schema and registry in:
- `schemas/hyperlink-mesh-node-manifest-v1.schema.json`
- `config/hyperlink-mesh-registry-v1.json`

The transport remains one adapter in that architecture. It is not the whole mesh.
