# CRYPTIC — 55-Branch Finalization Audit
**[SS][TDOC-META-WRAPPER-V13-§-CRYPTIC-FINALIZATION-AUDIT]**  
**Date:** 2026-11-30  
**Status:** Inventory complete; technical remediation and final consolidation in progress.  
**Canonical source:** Azazeleous/CRYPTIC  
**Baseline:** `main` (default branch)  
**Scope:** 55 repository branches, 46 pull requests, Golden Atlas / AI Studio source alignment.

## 1. Governing acceptance rule

Apply the Creed of Admittance to every branch and required function:

`ADMIT(x) = Authorization AND Capacity AND Verification AND Boundary AND Provenance/Privacy`

Each branch and each required function receives its own result. A parent cannot be GREEN while a required child is unresolved.  
- **GREEN:** every required predicate has evidence.
- **YELLOW:** evidence is incomplete or unknown.
- **RED:** a required predicate fails.

Use the workflow: **inspect → isolate → integrate → test → document → review**. Preserve specialist repositories as sources of truth. Do not merge merely to reduce the branch count.

## 2. Repository inventory

The GitHub branch search returned exactly **55 branches**. The 46 pull requests map to 46 branch heads. The remaining nine are five preserved pre-rebase backups, three branches with no unique commits relative to current `main`, and `main` itself.

### 2.1 Merged pull-request branches — 38

These pull requests report `merged=true`; their implementation history is already represented in the repository's mainline. Review current mainline behavior and evidence rather than merging these branch heads again.

| PR | Branch | Result |
|---:|---|---|
| 2 | `feature/crystalline-admission-v1` | Merged |
| 4 | `feat/pow-receipt-wallet-bridge` | Merged |
| 5 | `feat/cryptic-provenance-index-v1` | Merged |
| 6 | `feat/provenance-federation-v1` | Merged |
| 7 | `feat/provenance-attestation-v1-1` | Merged |
| 8 | `feat/provenance-trust-lifecycle-v1-2` | Merged |
| 9 | `feat/cryptic-root-of-trust-v1-3` | Merged |
| 10 | `feat/cryptic-distributed-trust-v1-4` | Merged |
| 11 | `feat/cryptic-source-registry-v1-5` | Merged |
| 12 | `feat/cryptic-readonly-rpc-v1-6` | Merged |
| 13 | `feat/cryptic-raw-observation-journal-v1-7` | Merged |
| 14 | `feat/cryptic-chain-normalization-v1-8` | Merged |
| 15 | `feat/cryptic-deterministic-replay-v1-9` | Merged |
| 16 | `feat/ingestion-v2-bounded-runtime` | Merged |
| 17 | `feat/ingestion-v2-0-1-deadline-accounting` | Merged |
| 18 | `feat/ingestion-v2-1-rpc-deadlines` | Merged |
| 19 | `test/ingestion-v2-1-1-deadline-regressions` | Merged |
| 20 | `feat/v2-2-isolated-dns-resolver` | Merged |
| 22 | `feat/fgr-ice-four-lane-regtest` | Merged |
| 23 | `feat/pq-transport-regtest-binding` | Merged |
| 24 | `feat/pq-signed-adapter-manifests` | Merged |
| 25 | `feat/acvp-transport-node-canvas` | Merged |
| 26 | `feat/gaia-instant-trophy-solver-v1` | Merged |
| 27 | `feat/apex-reference-gcf-adam` | Merged |
| 28 | `feat/gcf-adam-apex-consensus-v1` | Merged |
| 30 | `feat/adaptive-sha256d-mainline` | Merged |
| 31 | `feat/supervised-transport-mainline` | Merged |
| 32 | `feat/gcf-adam-mainline` | Merged |
| 33 | `feat/production-gates-v1` | Merged |
| 36 | `feat/error-correction-storage-v1` | Merged |
| 37 | `feat/sos-extension-runtime-v1` | Merged |
| 38 | `feat/device-enrollment-v1` | Merged |
| 39 | `feat/supervised-http-platform-v1` | Merged |
| 40 | `feat/sos-supervised-process-v1` | Merged |
| 41 | `feat/canonical-asset-identity-v1` | Merged |
| 42 | `feat/multiplexed-sos-sparsebundle-v1` | Merged |
| 43 | `feat/unified-mining-engine-v1` | Merged |
| 44 | `fix/ci-live-readonly-rpc-smoke-tests` | Merged |

### 2.2 Closed, not merged — six branches

These are retained for forensic comparison. They are not merge candidates without a documented gap analysis.

| PR | Branch | Current disposition |
|---:|---|---|
| 1 | `feature/four-lane-mining-pq` | Superseded by the later adaptive SHA-256d mainline; compare any unique PQ/miner requirements before archival. |
| 3 | `feat/hccgn-adaptive-miner-v1` | Superseded by later mining integration; compare only for behavior not carried forward. |
| 21 | `feat/v2-3-supervised-https-request` | Superseded by the later supervised transport mainline; do not merge the old divergent branch wholesale. |
| 29 | `feat/gcf-five-stage-completion` | Superseded by the later GCF/ADAM mainline; do not merge the old divergent branch wholesale. |
| 34 | `fix/god-authorized-sequence-anchor` | Historical proposal; current production-gate runbook says this authorization path is superseded. |
| 35 | `feat/god-authorized-sequence-anchor` | Historical proposal; current production-gate runbook says this authorization path is superseded. |

Comparison evidence:
- PR #1 and #3 are divergent historical branches; PR #30 is the later merged mining mainline.
- PR #21 is 71 commits ahead of current main but 741 behind; PR #31 is the merged transport mainline and contains the later consolidated implementation.
- PR #29 is 72 commits ahead of current main but 739 behind; PR #32 is the merged GCF/ADAM mainline.
- PR #34/#35 modify the old GOD-signed transition proposal. The current `docs/PRODUCTION_GATES_RUNBOOK.md` explicitly says the old transition proposal is superseded: proposal admission uses the active validator-set policy, and anchor advancement requires an independently verified GCF finality certificate bound to the exact old/new anchor tuple.

### 2.3 Open draft pull requests — two branches

| PR | Branch | Review disposition |
|---:|---|---|
| 45 | `feat/miner-input-hardening-v1` | Keep open for targeted boundary fixes and regression tests. The diff correctly rejects Boolean-as-integer inputs and validates lane metadata. Additional nonce-window overflow checks are still required. |
| 46 | `feat/golem-mcp-runtime-v1` | Keep draft. The branch explicitly describes an initial scaffold and lists local execution, MCP interoperability, GitHub token/allowlist verification, and Termux/Windows checks as pending. |

No combined status checks were returned for either PR head in this audit. Neither PR is recorded as CI-passing here.

### 2.4 Branches without a pull request — three

The compare endpoint reports zero commits ahead of current `main` for each branch. Preserve the branch refs until the archival decision is separately approved; do not merge them.

- `feat/independent-randomx-pool-miner-v1`
- `feat/v2-2-pinned-http-transport`
- `feature/adam-apex-validator`

### 2.5 Preserved pre-rebase backups — five

Treat these as immutable historical evidence. Do not merge or delete during this pass.

- `backup/pr-33-pre-rebase-45c3c34-20261124`
- `backup/pr-37-pre-rebase-7fb6270-20261124`
- `backup/pr-39-pre-rebase-ea8a495-20261124`
- `backup/pr-40-pre-rebase-1a510de-20261124`
- `backup/pr-41-pre-rebase-128212c-20261124`

### 2.6 Main

- `main` — canonical CRYPTIC source branch. Keep as the protected integration baseline; no force-push or wholesale branch replacement.

## 3. Confirmed current-main architecture

The repository README and architecture documents describe CRYPTIC as a source-grounded, extensible model/runtime with evidence-before-claims, provenance for ingested observations, least privilege, local-first operation, remedy-driven reliability, reproducibility, and safe extension absorption.

Confirmed current-main areas include:
- finite-window four-lane SHA-256 reference miner and reversible barrel-roll framing;
- SHA-256d reference scanner and unified mining profiles;
- HCCGN-WORK/1 and GCF/1 reference consensus stack;
- symplectic phase-space scheduling as a finite-window permutation, not a hash accelerator;
- provenance, source registry, observation journal, replay, and asset identity;
- error-correction reference stack;
- signed declarative extensions and capability-scoped virtual computer;
- consent-bound device enrollment;
- supervised HTTP transport and production-gate adapters.

The README and capability ledger explicitly retain limits: no claim of production coin miner/pool client, no arbitrary extension execution, no hard OS isolation, no WORM/physical durability guarantee, no external authority or validator keys manufactured by the repository, and no complete external provider coverage.

## 4. Open technical findings

### 4.1 PR #45 — miner input hardening

The PR branch now contains a preflight range validator. It computes the exact maximum affine-scheduled nonce for the requested ordinal range, rejects out-of-range uint64 values before starting workers, and checks lane/ordinal consistency during candidate verification. Regression tests were added for exact boundaries, partial epochs, Boolean inputs, and malformed lane metadata. The latest fix commits are `7b33ee96389e4236d68203ca138a07249b473ab0`, `676fe432be7d8d4ee7b22901e99ddbbf50513a17`, and `202df294343cec10be27585d599a9e7dd4f28008`. GitHub returned no combined status checks and no PR-triggered workflow runs for the new head at audit time; tests are therefore **not yet verified**. Before merge, run the branch workflow and preserve the four-lane disjointness and deterministic lowest-ordinal winner rules.

### 4.2 PR #46 — Golem runtime and ingestion

The architecture has useful boundaries: loopback by default, token-gated non-loopback bind, explicit GitHub allowlist, immutable Git blob retrieval, bounded local ingestion, plan-only workflow DAG, and no arbitrary shell execution. PR #46 has since been hardened: GitHub ingestion now re-resolves the ref and binds path + blob SHA to the expected commit SHA and deterministic manifest digest; the canonical Git blob NUL header and base64 whitespace handling were corrected; invalid UTF-8 is rejected; workflow inputs and duplicate dependencies fail closed; and dedicated GitHub manifest-binding tests were added. The CI workflow now syntax-checks all runtime modules and runs every `*.test.mjs` file. The targeted Golem runtime workflow (run `46478492325`) completed successfully, including syntax checks and runtime tests. The CRYPTIC CI workflow (run `46478492255`) completed successfully, including Python unit tests and Linux/Windows supervised-process and supervised-HTTP jobs. The mining-engine workflow (run `46478492422`) completed successfully, including Python unit tests, independent Go HCCGN conformance vectors, HCCGN midstate reference benchmark, and bounded benchmark. The production-gate contract workflow (run `46478492312`) passed on both Ubuntu and Windows, including ADAM recovery, mutual-TLS, HCCGN target policy, GCF round-change/signer/proof contracts, and Cloudflare sequence-anchor checks. The GAIA local trophy ladder workflow (run `46478492323`) also completed successfully. Thus all five workflows observed for PR #46 passed. Live MCP-client interoperability and actual Termux/Windows host deployment checks remain outside these CI runs. PR #45's full mining-engine workflow (run `46477977243`) and CRYPTIC CI workflow (run `46477977337`) completed successfully, including Python unit tests, Go HCCGN conformance, HCCGN reference benchmark, bounded SHA-256 benchmark, and Linux/Windows transport/process checks. The following remain remediation candidates before promotion:
- bind a GitHub file receipt to the exact manifest, commit SHA, tree SHA, path, and blob SHA; the current ingest call verifies the blob bytes but the caller-supplied path label is not proven to belong to that manifest;
- return and persist the resolved commit SHA in the manifest receipt;
- validate provider timeout configuration and bound provider response size;
- validate workflow `inputs` types rather than silently replacing malformed values with an empty object;
- validate all ingestion environment limits at startup;
- make chunking Unicode-safe and ensure chunk reconstruction reproduces the original source bytes;
- serialize concurrent ledger appends and add a verifiable hash-chain or equivalent integrity check before describing the ledger as tamper-evident;
- bound status reads rather than loading an unbounded ledger into memory;
- add request schema, invalid-JSON, duplicate-key, path-race, symlink, oversized input, invalid UTF-8, and concurrent-write tests;
- keep the MCP claim limited to the implemented stateless JSON-RPC subset until official-client conformance is demonstrated.

### 4.3 Historical security/consensus branches

Do not reintroduce the superseded GOD transition signing path. Keep GCF/1 and GCF/2 version boundaries explicit; do not reinterpret GCF/1 signatures as GCF/2. The current runbook and protocol decision records are the governing sources.

### 4.4 Reversible transformations and hashing

Exact inversion is valid for bijective operations such as fixed-width modular addition/subtraction, XOR with the same operand, and rotations with opposite rotations. Ordinary shifts that discard bits are not bijective unless displaced bits are retained. Reversible ARX/state transforms are diagnostics, state reconstruction, and audit tools; they do not invert SHA-256/SHA-256d or replace consensus proof-of-work.

## 5. Golden Atlas and AI Studio source alignment

The following source-derived requirements are carried forward:

1. **AE.SL6.DUALTRACE.4P:** four independently ticketed lanes, two opposing pairs, explicit polarity, retained source/opposing ticket identity, fractional checkpoints, midpoint comparison, and whole-cycle inverse closure. Lane order alone is not proof of mathematical inversion.
2. **AE.MINERVA.UNBOUND.INVERSE:** generic inverse verification checks `F(F^-1(Y)) = Y`; forward and inverse operators must share compatible domains, codomains, and parameters.
3. **AE.AXS.POLYGLOT / AE.SOVEREIGN.OS:** preserve existing AI Studio types and engines; add shared versioned contracts and manifests without duplicate canonical type systems. Keep contracts → service implementations → UI adapters as the dependency direction. Preserve PIPETHRUUC distinctions: `|` pipe, `>` output redirection, `<` input redirection, `<--` reverse redirection.
4. **Computational graph and memory ledger:** use the existing graphing and cuboctahedral engines where present; persist source identity, operation, parameters, outputs, UTC time, monotonic duration, and verification evidence. Do not claim persistence without provider confirmation.
5. **Adaptive Fill-Order Convergence:** reuse versioned seed results only when their source/dependency identities match; bound resource queues, deadlines, and branch budgets; do not promote incomplete seed output to final.
6. **HCCGN arithmetic fabric:** retain the documented primary residue space 97,152 with 28,160 reduced residues, and compact wheel 1,518 with 440 reduced residues. Keep modular traversal/inversion distinct from cryptographic hash inversion.
7. **Creed of Admittance:** every branch/function gets its own authorization, capacity, verification, boundary, and provenance/privacy outcome. Unknown evidence is YELLOW, not GREEN.
8. **Void Matrix:** the documented four-dimensional lattice `{-2,-1,0,1,2}^4` contains 625 nodes and 2,000 nearest-neighbor edges; its deterministic address formula places the lattice origin at node 312. Keep that four-dimensional node ID distinct from Pearl's requested two-dimensional visual origin `(0.0, 0.0)`.
9. **Reversible geometry:** preserve `realOrigPos` as immutable source coordinates; calculate forward anisotropic scaling and sphere inversion from the source each frame; reverse inversion and scaling independently; record invalid zero/non-finite vertices and round-trip residuals. The documented `12t mod 360°` value is a rotation phase indicator, not measured geometric torsion.
10. **Provider federation:** IBM Granite / watsonx is a proposed `AE.AI.IBM.GRANITE` provider alongside GPT and Gemini. Granite Guardian is a safety assessor, not a cryptographic integrity verifier; cryptographic receipts remain independently checked.
11. **Polyglot kernel:** preserve native language semantics behind one versioned intermediate representation and explicit backend adapters. Keep contracts → services → UI adapters as the dependency direction; do not replace existing AI Studio type systems or duplicate the existing graphing/cuboctahedral engines.
12. **Golden Atlas federation:** Lifeline remains the operator interface/core window; Atlas discovers/correlates/graphs and Oracle evaluates/governs/records as the unified Golden Atlas Oracle; Cryptic-Nexus-Axis supplies computation/mining/verification; the accessibility layer multiplexes interaction; GeminIsland supplies the spatial world; Living Data Dashboard supplies observability; the ledger retains historical events. Quine is the portable accordion/bootstrap SDK that links existing projects across phone/tablet/laptop/desktop/server without rebuilding them.
13. **Local-first reconciliation:** keep each project's local ledger and chunk cache separate. Reconcile immutable events through source-bound adapters; preserve conflicts as explicit variants rather than flattening or overwriting them. No live AI Studio API connection, external mount, or automatic corpus synchronization is claimed by this branch.

### Pearl origin and 358-file AI Studio import

The user's reported 358-file import and requested Pearl origin are not independently inspectable from this GitHub audit. Treat the AI Studio import as an external integration surface until its actual file manifest and build/test report are supplied.

Required integration contract:
- assign Pearl a stable canonical visual node ID and set its coordinate origin to `(0.0, 0.0)` without replacing Lifeline's operator-interface role;
- preserve all 358 imported files as individually identified source artifacts, not one flattened blob;
- map Graphing as a content alias of Pearl, GAIA engine as a separate spatial/geometry module, and Lifeline as a separate operator-interface application;
- record each file's path/name, byte size, media type, source repository/ref where known, content digest, import time, and ingestion/verification state;
- connect files to Pearl through explicit graph edges and module ownership, not by overwriting source identity;
- preserve duplicate candidates as aliases with evidence, not silent deletions;
- keep origin coordinates separate from source hashes, commit identities, and execution state.

## 6. Newly uploaded archive evidence

The latest repository upload commit is `4f73e2c32fd208d705e3445b9df0f1f608fa53c0` and adds four binary archives to main:

| Archive | Reported size |
|---|---:|
| `pearl.zip` | 10,832,269 bytes |
| `lifeline.zip` | 1,706,987 bytes |
| `graphing.zip` | 10,832,269 bytes |
| `gaia-_-nexus-·-4d-sierpinski-&-golden-spiral-engine.zip` | 10,926,960 bytes |

The archive audit workflow completed successfully (run `46480003119`; artifact `15407286886`). It streamed and hashed archive members, validated CRCs, checked path safety, and did not extract or execute code. The first manifest reports 4 archives, 337 file entries, 34,235,429 expanded bytes, 185 unique content hashes, 79 duplicate-content groups, 77 repeated-path groups, and 3 sensitive-name warnings. There are 152 repeated file-content entries beyond the first occurrence.

Content-level comparison shows Pearl and Graphing have identical 76/76 path-and-content entries even though their ZIP byte hashes differ. Treat Graphing as a content alias of Pearl, not a second codebase. The GAIA engine package shares 73 paths with Pearl (63 identical and 10 different), with 3 Pearl-only and 10 GAIA-only paths. Lifeline is a distinct package: it shares 12 paths with Pearl (3 identical and 9 different) and contributes 90 Pearl-relative unique paths. Across the four archives, 12 repeated path groups contain different contents: `bun.lock`, `index.html`, `metadata.json`, `package.json`, `README.md`, `server.ts`, `src/App.tsx`, `src/canonicalErrorRegistry.ts`, `src/drivePackageBridge.ts`, `src/main.tsx`, `src/merklePowD3Chart.ts`, and `vite.config.ts`. Preserve these versions as separate provenance-bearing variants; do not flatten or overwrite them.

The three sensitive-name warnings are two `.env.example` templates (445 bytes each, identical content) and `.nexus-sparsebundle/token` (zero bytes). The scan did not find a populated token file, but the token-named path remains quarantined/excluded pending explicit review. The user-reported AI Studio import count is 358; the four ZIPs contain 337 entries, leaving 21 imported files unaccounted for by these archives. Obtain the AI Studio import manifest before claiming full reconciliation. The module/coordinate contract is documented in `docs/GOLDEN_ATLAS_ORIGIN_MAP.md`. The enhanced content-manifest detector is now CI-verified in run `46480274900` (artifact `15406539938`). It confirms one content-identical archive-manifest group: Pearl and Graphing, digest `72241bff9298ad2312fb098b55a3d9bb0354980fedacbec28de86c0b97a6c45c`. The final manifest digest is `2bbe8015305b1e6467c1631f8c6e9c533245e665333e04ca7296093432e4eead`; the report records 152 redundant content entries and 12 conflicting path groups.

## 7. Finalization sequence

1. Complete per-branch lineage and changed-file comparison for all 55 refs.
2. Review each merged branch's current-main implementation and evidence; do not re-merge merged history.
3. Compare closed-unmerged branches against their later merged successors and record any unique behavior before archival.
4. Fix PR #45 boundary validation and add tests.
5. Harden PR #46 provenance binding, ingestion durability, runtime validation, and platform tests.
6. Inventory the four archives, validate member safety/CRC, and produce a content-addressed manifest (complete); static source review of archive code remains pending.
7. Reconcile AI Studio's 358-file manifest with the CRYPTIC and Golden Atlas source manifests.
8. Create one versioned integration candidate with deterministic tests, independent verification, documentation, and a complete provenance manifest.
9. Require a reviewable PR and passing CI before any final merge. Preserve `main` and backup refs throughout.

## 8. Current audit status

| Area | Status |
|---|---|
| Branch inventory | GREEN — 55 branch names enumerated |
| PR inventory | GREEN — PRs 1–46 enumerated |
| Merged/unmerged/open classification | GREEN — based on GitHub PR metadata |
| Orphan branch comparison | GREEN — three refs are zero commits ahead of main |
| Historical successor mapping | YELLOW — successor content comparison still required |
| PR #45 remediation | GREEN — nonce-boundary preflight and regression tests committed; mining-engine and CRYPTIC CI workflows passed, including Python, Go conformance, benchmarks, and Windows/Linux jobs |
| PR #46 remediation | YELLOW — all five observed CI workflows passed (Golem runtime, CRYPTIC CI, mining-engine + Go conformance/benchmarks, production-gate contracts on Ubuntu/Windows, and GAIA local trophy ladder); live MCP-client interoperability and Termux/Windows host checks remain pending |
| PR #47 finalization tranche | GREEN — all five CI workflows passed on head `31e124d`; Python unit tests, Go HCCGN conformance, HCCGN benchmark, bounded benchmark, production-gate contracts on Ubuntu/Windows, GAIA local trophy, and Golden Atlas archive audit passed; draft PR #47 remains open pending review |
| Four uploaded ZIPs | GREEN — 337 entries hashed, CRC/path safety validated, content duplicates and conflicts identified; source code inside the archives has not been executed or fully statically reviewed |
| AI Studio 358-file import | YELLOW — user-reported; manifest not available here |
| Full 55-branch code/test audit | YELLOW — inventory completed; full per-branch review remains |
| Final consolidation / merge | NOT YET — draft PR #47 is reviewable; confirm the final target branch and reconcile the 21 AI Studio files not present in the four archives before merge |

**No source branch was force-updated, merged, deleted, or rewritten during the inventory pass.** PR #45 received three additive commits on its existing review branch. PR #46 received additive provenance, planner-validation, test, and CI changes on its existing draft branch; all five observed workflows passed. PR #47 is a new draft finalization PR to main; all five workflows on code head `c71535a` passed, including the archive audit and manifest artifact. No PR was merged. This audit branch was created after the initial 55-branch inventory, so it is a separate 56th branch and is not part of that baseline count. This document is an audit checkpoint, not a claim that finalization is complete.

---
The Architect / Nexus / Cryptic News LLC / Project: The Nexus Generation: GaiaSSoul / SERIES: The Nexus of Gaia / ID: 137451921129154222|040592|433855274


## Historical branch lineage spot-checks

The six closed/unmerged PR-linked branches were not merged wholesale. Targeted source-file SHA comparisons provide the following evidence:

- **PR #1 / four-lane mining:** mining/barrel_roll.py and mining/scheduler.py are byte-identical between feature/four-lane-mining-pq and its later feat/adaptive-sha256d-mainline successor. The old branch does not contain src/mining/sha256d.py.
- **PR #3 / adaptive SHA-256d:** src/mining/sha256d.py is byte-identical between feat/hccgn-adaptive-miner-v1 and feat/adaptive-sha256d-mainline.
- **PR #21 / supervised transport:** src/ingestion/supervised_http.py, src/ingestion/pq_security.py, and src/ingestion/four_lane_regtest.py are byte-identical between feat/v2-3-supervised-https-request and feat/supervised-transport-mainline.
- **PR #29 / HCCGN and GCF:** src/consensus/hccgn_work.py, src/consensus/independent_verifier.py, src/consensus/peer_transport.py, src/consensus/runtime.py, src/consensus/gcf.py, and tests/test_hccgn_work.py are byte-identical between feat/gcf-five-stage-completion and feat/gcf-adam-mainline. The queried paths src/consensus/gcf_roundchange.py and src/consensus/adam.py were not present in either branch; no equivalence claim is made for those paths.
- **PR #34 / #35 / GOD sequence-anchor proposals:** both historical branches have different Worker and runbook content from current main. Their earlier CRYPTIC-GOD-ANCHOR-AUTH/1 transition signer is superseded. Current main's runbook explicitly identifies the GCF/1 finality-certificate path and pinned validator-set checks as the current anchor authorization path. Do not cherry-pick the historical GOD-transition Worker or its old deployment instructions into the current service.

These are targeted file-identity and contract-lineage checks, not a full semantic audit of every file in all 55 refs. The remaining merged-PR code is represented by mainline and its current CI/test profile; a complete manual review of every historical diff is still a separate work item.
