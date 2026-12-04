# Golden Atlas — Pearl Origin and Module Map
**[SS][TDOC-META-WRAPPER-V13-§-GOLDEN-ATLAS-ORIGIN-MAP]**  
**Status:** Source-manifest-backed integration proposal  
**Coordinate frame:** golden-atlas-2d-cartesian-v1

## 1. Canonical origin

Set the Pearl node as the canonical visual/spatial origin:

- Stable node ID: golden-atlas:pearl:v1
- Coordinate: (0.0, 0.0)
- Role: fixed center anchor for the Golden Atlas graph and the coordinate frame used by connected visual modules.

Pearl's origin is not a command to rebuild every project inside Pearl or replace Lifeline as the operator interface. Preserve existing project shells, engines, ledgers, and caches. The origin coordinate is presentation geometry only; it does not replace file hashes, source repository identities, version identities, or verification receipts.

## 2. Archive identities

The first successful archive inventory produced these content-manifest digests:

| Archive | Entries | Content manifest SHA-256 | Disposition |
|---|---:|---|---|
| pearl.zip | 76 | 72241bff9298ad2312fb098b55a3d9bb0354980fedacbec28de86c0b97a6c45c | Canonical Pearl root |
| graphing.zip | 76 | 72241bff9298ad2312fb098b55a3d9bb0354980fedacbec28de86c0b97a6c45c | Exact content alias of Pearl |
| lifeline.zip | 102 | a0f3c029de3f147a80e0aec5e903a1ac0cd4c889fcf071b551727b3bb2c5cf98 | Separate Lifeline application/service |
| gaia-_-nexus-·-4d-sierpinski-&-golden-spiral-engine.zip | 83 | a0136465fbc83bbdaa036b6bbb57247ca6c14c5190931cb904e6684312dc7a3a | Separate GAIA engine variant |

Pearl and Graphing have identical path-and-content manifests across all 76 entries. Their ZIP byte hashes differ, but their file content identities do not. Graphing should therefore be represented as a semantic role/alias node, not a second copy of the same source tree.

## 3. Module relationships

### Pearl — root
The Pearl archive contains the core application and engines, including:
- Hamiltonian core and Genesis evidence;
- Creed admittance and Living System convergence/registry;
- memory fabric and memory stream visualization;
- sparse-band cryptographic engine;
- Merkle proof-of-work chart;
- Drive package bridge and sparse mount integration.

These modules are registered as Pearl package capabilities in the graph while retaining their own module IDs and file hashes. Their placement in the visual graph does not change their runtime ownership or turn Pearl into the only application shell.

### Graphing — alias/facet
Graphing is content-identical to Pearl. Preserve its semantic role as a graphing/visualization facet, but resolve its source identity to Pearl's existing file hashes. Do not import a second duplicate tree.

### GAIA Sierpinski / Golden Spiral engine — satellite module
The GAIA engine package shares 73 paths with Pearl:
- 63 shared paths are byte-identical;
- 10 shared paths differ;
- 3 paths exist only in Pearl;
- 10 paths exist only in GAIA.

Keep the GAIA-specific versions in a separate module namespace. Shared identical files can reference the Pearl content identity; differing files must remain distinct versioned artifacts until reviewed.

### Lifeline — separate application/service
Lifeline is a distinct package with audio, dashboard, Catalan-tree, quantum simulation, terminal, P2P, and mining visualization components. It shares only 12 paths with Pearl:
- 3 are byte-identical;
- 9 have different contents;
- 90 Lifeline paths are not present in Pearl.

Keep Lifeline as the operator interface/core application node connected to Pearl through explicit shared contracts and API boundaries. Do not overlay its server.ts, package.json, index.html, src/App.tsx, src/main.tsx, or vite.config.ts onto Pearl.

## 4. Federated project roles

Preserve the cross-project role assignments from prior Golden Atlas iterations:
- **Lifeline:** operator interface and core application window.
- **Golden Atlas Oracle:** unified Atlas/Oracle intelligence; Atlas discovers, correlates, and graphs, while Oracle evaluates, governs, and records.
- **Cryptic-Nexus-Axis:** computation, mining, and graph/verification substrate.
- **Accessibility layer:** multiplexed access and interaction bridge.
- **GeminIsland:** spatial world and scene environment.
- **Living Data Dashboard:** observability and telemetry.
- **Ledger:** historical, immutable decision/event record.
- **Quine:** portable accordion/bootstrap SDK linking existing projects across phone, tablet, laptop, desktop, and server without rebuilding them.

Keep each project's local ledger and chunk cache separate. Reconcile immutable events through source-bound adapters; keep conflicts visible instead of flattening or overwriting them. The dependency direction remains contracts → services/adapters → UI. No live AI Studio API connection, external mount, or automatic corpus synchronization is claimed by this archive audit.

## 5. Conflicting path policy

The first manifest identified 12 repeated path groups with different content across packages:

- bun.lock
- index.html
- metadata.json
- package.json
- README.md
- server.ts
- src/App.tsx
- src/canonicalErrorRegistry.ts
- src/drivePackageBridge.ts
- src/main.tsx
- src/merklePowD3Chart.ts
- vite.config.ts

Resolution rule:
1. Preserve each original file as an immutable source artifact.
2. Record archive name, original path, SHA-256, size, and content-manifest identity.
3. Assign each version to its owning module.
4. Promote shared code into a common package only after an explicit API/contract comparison and tests.
5. Never use last-write-wins or silently overwrite a conflicting file.

## 6. Import reconciliation and safety

The four archives contain 337 file entries. The user's AI Studio import count is 358, leaving 21 entries not accounted for by these four archives. Reconcile those additional entries against the AI Studio import manifest before declaring the import complete.

The initial scan identified:
- two .env.example templates, 445 bytes each, with identical content;
- one .nexus-sparsebundle/token entry, zero bytes.

The token-named entry remains quarantined and excluded from the import even though it is empty. No secret values were inspected or needed for this decision.

## 7. Suggested graph contract

Use a typed graph model rather than a flattened directory:

- Pearl: fixed coordinate-origin node at (0.0, 0.0).
- Graphing: visualization facet/alias edge to Pearl's identical content manifest.
- GAIA engine: separate spatial/geometry engine node with its own source manifest.
- Lifeline: operator-interface/core application node with its own source manifest.
- Golden Atlas Oracle, Cryptic-Nexus-Axis, accessibility, GeminIsland, Living Data Dashboard, Ledger, and Quine: federated project nodes with explicit ownership and contract edges.
- File nodes: immutable content-addressed identities.
- Edges: explicit module ownership, dependency, alias, shared-contract, and verification relationships.

The deterministic layout may position satellite nodes around Pearl, but the exact positions should be computed from the final dependency graph and remain separate from source identity. Pearl's origin must remain fixed at (0.0, 0.0).

---
The Architect / Nexus / Cryptic News LLC / Project: The Nexus Generation: GaiaSSoul / SERIES: The Nexus of Gaia / ID: 137451921129154222|040592|433855274
