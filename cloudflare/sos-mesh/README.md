# Cryptic SOS Mesh — source recovery and mining extension

The worker.mjs file is recovered from the deployed Cloudflare Worker and is the source baseline for this branch. It must be reviewed against any later dashboard edits before deployment.

## Live inventory observed 2026-12-11

- Worker: cryptic-sos-mesh; deployed on workers.dev; D1 binding DB points to the existing cryptic-sos-mesh database.
- The current deployed action allowlist contains only nexus.health, nexus.echo, and sos.mesh.status. Mining dispatch is not enabled in the deployed worker.
- The deployed settings do not include AGENT_HMAC_SECRET even though the source's agent poll/result endpoints require it. Agent authentication therefore lacks a configured key until one is provisioned on both sides.
- The current deployed worker has no R2 binding. The existing R2 bucket cryptics is empty and has no object-lock retention rules.
- The separate cryptic-miner-telemetry D1 currently has zero telemetry samples. The separate nexus-penguin-relay-v1 D1 has no enrolled devices or queued messages; its worker explicitly reports execution disabled.
- gaia-genesis-device-relay is a WebSocket/MCP relay with a Durable Object and distinct device/chat tokens. It is not the USB mining protocol.
- cryptic-capability-gateway's opaque envelope endpoint returns an acceptance receipt but does not persist the payload. cryptic-message-bus has HMAC authentication but no D1 binding. Neither is the mining receipt archive.

## Mining extension in this source branch

The source extension adds a cryptic.mining.job action guarded by both:
1. MINING_DISPATCH_ENABLED=true; and
2. the caller email being in MINING_DISPATCH_EMAILS, which adds the mining:dispatch scope during identity exchange.

The job payload must match cryptic.usb-sha256d-job.v1, including the exact 76-byte header prefix, separate share/network targets, bounded uint32 nonce window, and expiry no more than five minutes ahead.

The agent result handler archives canonical receipt JSON to R2 under a content-addressed SHA-256 object key, then writes searchable receipt metadata and local ledger lineage into D1. D1 stores the reference, not the full receipt bytes.

## Required deployment bindings and secrets

- D1 binding DB: existing cryptic-sos-mesh database.
- R2 binding MINING_RECEIPTS: existing cryptics bucket.
- Secret AGENT_HMAC_SECRET: must be generated on the local USB host and provisioned to Cloudflare without committing it to Git.
- Existing MESH_SIGNING_SECRET, Firebase/portal issuer and JWKS settings, AGENT_ID and ALLOWED_ORIGINS must be preserved exactly.
- MINING_DISPATCH_ENABLED remains false until a real local agent is enrolled and its exact email is approved.
- MINING_DISPATCH_EMAILS must contain only the authorized mining operator identity.

Never put secrets in wrangler files, source code, receipts, GitHub issues, or public GAIA pages.

## Sparsebundle and archive semantics

A sparsebundle is a filesystem container made of bands; it does not accelerate SHA-256 mining. Keep one writable owner per mounted bundle. Checkpoint/close it before replication. Archive canonical receipt bytes by digest to R2 and require read-back SHA-256 equality before recording replication success. The current R2 bucket has no lock rules, so this is content-addressed storage, not WORM retention.

## Deployment gate

Do not deploy this branch until the recovered source is reconciled with the current live Worker, the R2 binding and D1 migration are applied, AGENT_HMAC_SECRET is provisioned on both Cloudflare and the USB host, the local vendor driver is reviewed, and the mTLS LAN certificates are enrolled. The example Wrangler file is not a production replacement for the current worker settings.
