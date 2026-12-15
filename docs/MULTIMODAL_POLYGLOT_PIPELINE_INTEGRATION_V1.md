# Multimodal Polyglot Pipeline Integration v1

Status: ARCHITECTURE MAPPING; runtime adapters not yet certified.

This document maps the two supplied architecture diagrams into CRYPTIC's existing provenance, ingestion, geometry, device, model and web boundaries.

## Pipeline A — HyperTerminal Polyglot OS

1. **Ephemeral ingestion**: Python, Node, browser runtimes, and local tools submit bounded artifact envelopes. Treat the ephemeral VFS as scratch space, not durable truth. Snapshot before cleanup.
2. **Snapshot/watch**: QuickLook-like watcher computes exact-byte digests and unified diffs. Preserve both artifact identity and observation identity.
3. **Multimodal compilation**: visual canvases, procedural SVG/WebGL, terminal logs, audio metadata and source documents become a manifest-bound export bundle. EPUB/HTML export is a projection, not the authoritative source.
4. **Relay transport**: WebSocket or HTTP RPC transports typed envelopes, visual frames and audio chunks. Legacy diagram ports 6666/8765 are documentation hints only; do not open them without an explicit bind/interface, auth, TLS, framing, replay and firewall review.
5. **Persistence**: Git commits are source lineage; the append-only ledger is evidence lineage; cloud object stores are redundant artifact copies. Rclone/Drive/Dropbox synchronization must not be treated as transactional block storage. Use immutable object keys, checksums, retries and conflict receipts.

## Pipeline B — 4D spatial WebRTC/HRTF

- Keep 4D kinematic state, 6-plane Givens rotations, WebRTC media transport, and HRTF rendering as separate typed modules.
- Validate the 4D transformation matrices and preserve coordinate-frame metadata.
- Use WebRTC DTLS-SRTP for media transport; peer discovery/beacons must not disclose private addresses or trust unauthenticated peers.
- Convert spatial coordinates into Web Audio panner/HRTF parameters only at the renderer boundary.
- Audio PCM, video frames, coordinate transforms and experiment events need independent timestamps/sequence numbers and provenance.
- Inverse-cube acceleration labels and other physical interpretations remain hypotheses until dimensional analysis and benchmark/physical evidence support them.

## Shared event model

`INGESTED -> SNAPSHOTTED -> NORMALIZED -> TRANSPORTED -> VERIFIED -> LEDGERED -> EXPORTED`

Every transition produces a receipt with parent hash, exact source identity, parser/adapter version, sequence number, timestamp, result and evidence digest.

## Required controls

- Sandbox all parsers, renderers, and imported scripts; public page code never gets shell access.
- Enforce payload size, CPU, memory, time, recursion and media-duration limits.
- Redact secrets before model ingestion; never index credential files, private keys, wallet seeds, .env, cookies, or auth headers.
- Use authenticated, short-lived, scoped capabilities for RPC and device access.
- Keep local ephemeral storage separate from durable ledger and backups.
- Do not call a backup redundant until a restore test passes.
- Blue-Line displays state changes from server-signed or independently verifiable receipts; UI animation alone is not evidence.

## Relation to existing CRYPTIC code

The existing CRYPTIC repository already contains ingestion/source registries, provenance commitments, model interfaces, device enrollment, supervised HTTP transport, WebRTC-adjacent media/device boundaries, Riemannian geometry and symplectic phase-space mining. Integrate through those canonical interfaces rather than copying parallel implementations from diagram prototypes.
