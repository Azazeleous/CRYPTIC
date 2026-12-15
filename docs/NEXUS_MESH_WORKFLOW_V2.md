# NEXUS Mesh Workflow Contract v2

Status: V2 SENDER AND RECEIVER FILES COMMITTED; END-TO-END DISPATCH NOT YET VERIFIED.

## Purpose

Connect GAIA/NEXUS repositories through independently attempted GitHub Actions events. The mesh coordinates work without making repositories captive to one another.

## Protocol

Event type: `nexus_mesh_update`

Current protocol: `nexus-mesh/2`; receivers retain compatibility with `nexus-mesh/1`.

V2 fields:
- `protocol`
- `source.repository`, `source.commit`, `source.workflow_run_id`, `source.workflow_run_url`
- `observed_at` (UTC ISO-8601)
- `beat` (workflow run number)
- `lattice` (GAIA four-dimensional lattice address)
- `integrity.sha256` (SHA-256 over canonical event body before integrity fields)
- `integrity.fnv1a32` (diagnostic only)

The lattice address uses the finite 5×5×5×5 grid: 625 nodes, 2,000 nearest-neighbor edges, coordinates from -2 through 2, and deterministic node IDs 0–624. Event placement is derived from the SHA-256 of the canonical base event. It is a routing/visualization coordinate, not a physical location, semantic classification, authorization token, or unique event ID.

See `docs/GAIA_LATTICE_MESH_V1.md` for the full mapping and invariants.

## Current targets

- `machackabook/NEXUS`
- `machackabook/Gaia-The-Nexus-Generation`
- `machackabook/The-Nexus-Generation`
- `machackabook/Project-NexusCryptic`
- `machackabook/NEXUS-SENTINEL-LEDGER`
- `NexusCryptic/NEXUS_Protocol`
- `NexusCryptic/Gaia-The-Nexus-Generation`
- `NexusCryptic/The-Ledger`
- `Azazeleous/OMNI-KERNEL-The-Oracle-Singularity`
- `Azazeleous/The-Golden-Atlas-Forge`
- `Azazeleous/nexus-ncbre-provenance-ledger-`

These are the identified first-party GAIA/NEXUS-related repositories selected from the connected Azazeleous and Machackabook accounts. This is not a claim that every repository in either account is a mesh participant.

## Workflow behavior

1. CRYPTIC CI succeeds or an operator manually dispatches the sender.
2. Sender builds one v2 event and deterministic lattice address.
3. Sender attempts each target independently.
4. Receiver validates source metadata, lattice mapping (v2), SHA-256, and FNV-1a diagnostic.
5. Receiver publishes a receipt artifact; it does not mutate source code or repository state.
6. A GitHub accepted dispatch is not counted as receiver execution or receipt publication until the receiver run proves it.

## Non-captivity

- No target is a required runtime dependency of CRYPTIC.
- Dispatch failure does not fail local CI.
- No target is cloned, overwritten, or merged.
- No hidden phrase is treated as a credential.
- No token is embedded in source, logs, or payloads.
- Local work remains available when the mesh is offline.

## Activation

Add `NEXUS_MESH_TOKEN` as a GitHub Actions secret in `Azazeleous/CRYPTIC`. Use a narrowly scoped token with dispatch permission for the listed target repositories. Do not paste the token into chat, commit it, or include it in event payloads.

Until that secret is configured and a live sender run produces receiver runs and receipt artifacts, the end-to-end mesh remains unverified.
