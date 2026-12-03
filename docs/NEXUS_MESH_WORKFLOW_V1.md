# NEXUS Mesh Workflow Contract v1

Status: RECEIVER_IMPLEMENTATIONS_VERIFIED / END_TO_END_DISPATCH_NOT_YET_VERIFIED.

## Purpose

Connect related GAIA/NEXUS repositories through GitHub Actions events without making any repository depend on another repository's availability.

## Current known targets

- `machackabook/NEXUS`
- `machackabook/Gaia-The-Nexus-Generation`
- `NexusCryptic/NEXUS_Protocol`
- `NexusCryptic/Gaia-The-Nexus-Generation`
- `NexusCryptic/The-Ledger`

The list is intentionally explicit. It is not a claim that every connected account or repository has been inventoried. The Crypticmetaverse account currently exposes no repositories through the connected GitHub integration.

## Event contract

Event type: `nexus_mesh_update`

Payload fields:

- `protocol`: `nexus-mesh/1`
- `source.repository`: source repository full name
- `source.commit`: source commit SHA
- `source.workflow_run_id`: originating workflow run ID
- `source.workflow_run_url`: originating workflow URL
- `observed_at`: UTC ISO-8601 timestamp
- `beat`: originating workflow run number
- `integrity.sha256`: SHA-256 of the canonical event body before integrity fields
- `integrity.fnv1a32`: FNV-1a-32 diagnostic fingerprint of the same canonical event body

SHA-256 is the integrity digest. FNV-1a-32 is a non-cryptographic diagnostic fingerprint only; it is not authentication, a signature, or a security boundary.

## Workflow behavior

1. The source repository completes its existing `CRYPTIC CI` workflow successfully, or an operator starts the mesh workflow manually.
2. The sender emits one `repository_dispatch` event per configured target.
3. Each target is attempted independently. One unavailable target does not cancel delivery attempts to other targets.
4. If `NEXUS_MESH_TOKEN` is absent, the sender records a clear skip and exits successfully. Local CI and repository work remain unaffected.
5. Five registered downstream repositories currently contain `repository_dispatch` receivers for `nexus_mesh_update`; each validates the envelope and integrity fields and publishes a receipt-only artifact. Receiver execution and successful end-to-end delivery still require independent run evidence.


## Verified receiver implementations

The following repositories contain `.github/workflows/nexus-mesh-receive.yml` with the same blob SHA `eb2f25034350111845e1cd1a119214d01cf6f9df`:

- `machackabook/NEXUS`
- `machackabook/Gaia-The-Nexus-Generation`
- `NexusCryptic/NEXUS_Protocol`
- `NexusCryptic/Gaia-The-Nexus-Generation`
- `NexusCryptic/The-Ledger`

The receiver validates protocol `nexus-mesh/1`, the approved source repository, source commit, workflow run metadata, SHA-256, and FNV-1a-32 diagnostic fingerprint. It then uploads a `nexus-mesh-receipt/1` artifact. This is receipt-only; it does not merge code, mutate repository state, or establish computational capability exchange.

The sender currently requires `NEXUS_MESH_TOKEN` to be configured in the CRYPTIC repository Actions secrets. Without it, dispatch is skipped. The missing-token summary path was corrected to use the supported Actions summary list method; an execution after this correction is still required to verify the fix.

## Non-captivity guarantees

- No target repository is a runtime dependency of CRYPTIC.
- No target is cloned, overwritten, merged, or granted write access by this workflow.
- Dispatch failure does not fail local CI.
- The sender does not silently retry or claim delivery when GitHub rejects a dispatch.
- Each repository remains independently buildable and operable.
- Cross-repository changes remain separate, reviewable commits in their respective repositories.

## Activation requirement

Configure `NEXUS_MESH_TOKEN` as a repository Actions secret. It must be a narrowly scoped GitHub token or GitHub App installation token with permission to create repository dispatches in the listed targets. Do not place credentials in this file or in workflow payloads.

Downstream repositories must add a receiver workflow for `repository_dispatch.types: [nexus_mesh_update]`. Until that receiver exists, a successful dispatch means only that GitHub accepted the event—not that the target processed or integrated it.
