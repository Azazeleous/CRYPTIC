# Neutronality Unified Mesh — Canonical Runtime

Python 3.10+; local-first; loopback-only. This is the additive V1 runtime for CRYPTIC.

## Run
\`\`\`bash
cd integrations/neutronality
bash run.sh
\`\`\`
Open http://127.0.0.1:8787. First boot creates a local API token at data/api.token (mode 0600) and prints it once. AES-256-GCM key is created at data/mesh.key (mode 0600).

For an explicitly enrolled peer, provision the same 32-byte key as NEXUS_MESH_KEY_HEX through the OS secret store. Never commit the key. HTTP remains bound to 127.0.0.1; use an authenticated TLS tunnel for remote access.

## API
- GET /api/health — non-sensitive health status.
- GET /v1/mesh/status — public, non-sensitive status projection (schema 1.1). It reports aggregate node counts and 24-hour alert counters without exposing device identifiers; mining adapters remain empty, mint disabled, replay verifier unavailable, and ADAM YELLOW until real services register. For a separate browser origin, set NEXUS_MESH_ALLOWED_ORIGIN to that exact origin; wildcard CORS is not supported.
- GET /v1/nodes — authenticated device inventory; ONLINE requires a signed heartbeat within 180 seconds.
- GET /v1/nodes/alerts — authenticated node state-change, revocation, and software-revision alert feed (last 500 events).
- POST /v1/nodes/enroll — authenticated operator enrollment; returns one per-device credential once. Prefer the gateway-only enroll_node.py CLI, which writes the credential to a mode-0600 file and never prints it.
- POST /v1/nodes/heartbeat — per-device HMAC-SHA256 signed heartbeat with timestamp and replay-resistant nonce; includes repository slug and checked-out Git commit.
- A changed commit emits `mesh.node.software_revision_changed`; a local policy consumer can then verify the node and staged update. This alert never executes code.
- POST /v1/nodes/revoke — authenticated credential revocation.
- GET /api/verify — authenticated hash-chain verification.
- GET /api/events — authenticated decrypted event view.
- POST /api/events — authenticated allowlisted event ingest.
- POST /api/ingest — strict base64-to-UTF-8 ingest; base64 is not encryption.
- POST /api/snapshot — encrypted .nxsnap archive.

All data endpoints require Authorization: Bearer <local-token>. Payloads are AES-256-GCM encrypted before storage. The SQLite ledger is tamper-evident, not immutable against a privileged filesystem administrator. GitHub authentication does not enroll a device: an operator must explicitly approve it, and each device receives an independent credential. Device heartbeats contain minimal platform/capability/health metadata only; GPS, Bluetooth, MAC, and IP observations are not collected.

## ADAM / RAVEN / EYTE
Events pass through an ATPOINT-style SHA-256 fingerprint, RAVEN seal, and EYTE observation wrapper. Payloads are recorded, never executed. Promotion remains Observe → Propose → Validate → Promote.

## Visual and research layers
The browser view is a procedural WebGL2 signed-distance torus with a Conway-style cellular automaton overlay. Hamiltonian geometry, triangular tessellation, entropy metrics, and hash-grid-inspired fields are visualization primitives. No trained NeRF/MVImgNet model is bundled or claimed.

The N16 symbolic transducer in machackabook/ideal-enigma is reversible serialization only, not encryption. Use AES-GCM for confidentiality and authenticity.

## Safety
- Loopback binding only; no default port forwarding.
- No arbitrary shell, remote code, or command execution.
- No raw microphone, keystroke, or chat capture by default.
- Never commit API tokens, encryption keys, or private payloads.
- Shared encryption key is an explicit operator enrollment step.


## Local alert reconciliation

Run node_reconciler.py on the same gateway host as the mesh runtime. It polls the authenticated node-alert feed and node inventory, confirms that the alerting node has a fresh HMAC-verified heartbeat and matching repository revision, and writes a hash-chained JSONL reconciliation receipt. It never runs commands on the node, installs software, changes routes, or promotes a release. The reconciler reads the runtime's protected data/api.token file by default (or an explicit NEXUS_MESH_ADMIN_TOKEN override); keep this credential on the gateway only and never distribute it to workers. The gateway and reconciler systemd templates are nexus-neutronality.service and nexus-node-reconciler.service. Run both under the same dedicated nexus-mesh service account so the reconciler can read the gateway's mode-0600 api.token file. Ensure the data and archive directories are writable only by that account.
