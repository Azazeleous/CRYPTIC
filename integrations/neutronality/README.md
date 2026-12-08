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
- GET /v1/mesh/status — public, non-sensitive status projection. It reports local-ledger scope only, with mining adapters empty, mint disabled, replay verifier unavailable, and ADAM YELLOW until real services register. For a separate browser origin, set NEXUS_MESH_ALLOWED_ORIGIN to that exact origin; wildcard CORS is not supported.
- GET /api/verify — authenticated hash-chain verification.
- GET /api/events — authenticated decrypted event view.
- POST /api/events — authenticated allowlisted event ingest.
- POST /api/ingest — strict base64-to-UTF-8 ingest; base64 is not encryption.
- POST /api/snapshot — encrypted .nxsnap archive.

All data endpoints require Authorization: Bearer <local-token>. Payloads are AES-256-GCM encrypted before storage. The SQLite ledger is tamper-evident, not immutable against a privileged filesystem administrator.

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
