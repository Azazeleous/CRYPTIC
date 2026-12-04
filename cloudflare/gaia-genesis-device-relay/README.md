# GAIA Genesis Device Relay — NtoEther enhancement

This source is an additive enhancement for the already-deployed `gaia-genesis-device-relay` Worker and its existing SQLite Durable Object class `GaiaRelay`.

## Preserved interfaces

- `GET /health` remains public and reports readiness plus connected device count.
- `GET /device` remains an authenticated WebSocket upgrade using the existing `DEVICE_TOKEN`.
- `POST /mcp` remains authenticated with the existing `CHATGPT_TOKEN` and preserves the current request/response frame format.
- Existing Durable Object binding `GAIA_RELAY` and class `GaiaRelay` are unchanged.
- No new secret, namespace, route, or migration is required.

## NtoEther event contract

Devices may send `{ "type": "ether.event", "event": { ... } }` on their existing authenticated device socket. The Durable Object validates protocol, identity, timestamp, payload size, and TTL; deduplicates event IDs; decrements TTL; and forwards to matching connected device nodes. A receipt is returned to the source socket.

Events use protocol `ntoether/1` and carry ID, type, source, target, timestamp, correlation ID, TTL, and JSON payload. Raw event bodies are not logged.

## Existing deployment facts

- Worker: `gaia-genesis-device-relay`
- Durable Object class: `GaiaRelay`
- Existing Durable Object namespace: `8246d3f7e02b41a1bfedfbfcb26624b8`
- Existing compatibility date: `2026-11-19`
- Required external secret names: `DEVICE_TOKEN` for /device and `CHATGPT_TOKEN` for /mcp. Live Cloudflare inventory currently reports no secret bindings; provision them before expecting either authenticated endpoint to work.

## Deployment safety

Use the Cloudflare Worker Script Content endpoint for a content-only update after this pull request's checks pass. That endpoint replaces module content without changing Worker configuration or metadata. Do not use a full script upload that omits existing bindings or secret configuration.

After deployment, read back Worker settings and deployment metadata, then verify `/health`, one authenticated device connection, MCP request/response compatibility, and two-node NtoEther event delivery. A successful upload alone is not proof of mesh operation.
