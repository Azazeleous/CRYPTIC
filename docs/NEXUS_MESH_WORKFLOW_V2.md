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

The current mesh covers 24 first-party recipient repositories across the connected Azazeleous, Machackabook, and NexusCryptic identities.

The public inventory lists 18 public recipients by name. Six private recipients are represented only by numeric repository IDs and owner names in `config/nexus-project-scope.json`; their repository names are resolved inside the authenticated workflow and are not written to public logs or documentation.

Public recipients:

- `machackabook/Gaia-The-Nexus-Generation`
- `machackabook/The-Nexus-Generation`
- `machackabook/Nexus_Core`
- `machackabook/nexus-repo-sync`
- `NexusCryptic/NEXUS`
- `NexusCryptic/Welcome-Sentience`
- `NexusCryptic/NEXUS_Protocol`
- `NexusCryptic/The-Ledger`
- `Azazeleous/OMNI-KERNEL-The-Oracle-Singularity`
- `Azazeleous/The-Golden-Atlas-Forge`
- `Azazeleous/nexus-ncbre-provenance-ledger-`
- `Azazeleous/-z-m`
- `machackabook/Welcome-Sentience`
- `Azazeleous/Geocore-Shepopalopadousard-Tone-Engine`
- `Azazeleous/Graphing`
- `Azazeleous/CVC`
- `Azazeleous/The-Mint`
- `Azazeleous/A-Space-Above-The-Clouds`

Each target has a receipt-only receiver for `nexus_mesh_update`. The receiver validates the event and publishes a workflow artifact; it does not merge source code, rewrite history, or mutate the target repository.

The inventory pass found 123 accessible repositories across the connected identities. The 24 recipients above are the reviewed first-party project scope, including the master integration spine and its specialist visual, computational, audio, minting, and forensic components. Unrelated upstream/tooling copies and demonstration templates are not automatically treated as GAIA/NEXUS project members.

## Credential routing

The sender supports owner-scoped secrets:
- `NEXUS_MESH_TOKEN_AZAZELEOUS`
- `NEXUS_MESH_TOKEN_MACHACKABOOK`
- `NEXUS_MESH_TOKEN_NEXUSCRYPTIC`

The legacy `NEXUS_MESH_TOKEN` remains supported as a fallback when one credential legitimately has access to all targets. Prefer owner-scoped credentials. Each token should have only the `Contents: write` repository permission on the selected target repositories. A missing owner token skips only that owner's targets; it does not stop other owners or local CI.

## Workflow behavior

1. CRYPTIC CI succeeds or an operator manually dispatches the sender.
2. Sender builds one v2 event and deterministic lattice address.
3. Sender attempts each target independently using the matching owner-scoped credential.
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

Add the owner-scoped secrets in the GitHub Actions secrets for `Azazeleous/CRYPTIC`. Do not paste tokens into chat, commit them, or include them in event payloads.

Until the required secrets are configured and a live sender run produces receiver runs and receipt artifacts, the end-to-end mesh remains unverified.
