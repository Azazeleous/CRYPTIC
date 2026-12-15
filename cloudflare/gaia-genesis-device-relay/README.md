# GAIA Genesis Device Relay — NtoEther enhancement

This source is an additive enhancement for the existing \`gaia-genesis-device-relay\` Worker and its SQLite Durable Object class \`GaiaRelay\`.

## Preserved interfaces

- \`GET /health\` remains public and reports readiness plus connected device count.
- \`GET /device\` remains a Bearer-token-authenticated WebSocket upgrade using \`DEVICE_TOKEN\`.
- \`POST /mcp\` remains authenticated with \`CHATGPT_TOKEN\` and preserves the existing request/response frame format.
- Existing Durable Object binding \`GAIA_RELAY\` and class \`GaiaRelay\` remain unchanged.
- No new secret, namespace, route, or migration is required by the source change.

## NtoEther event contract

Devices send \`{ "type": "ether.event", "event": { ... } }\` on the existing authenticated device socket. The Durable Object validates the protocol, event fields, clock skew, payload size, TTL, and source-label/socket-label match. It then atomically claims the event ID in Durable Object storage, decrements TTL, and forwards to matching connected device nodes. A receipt is returned to the source socket.

Event-ID claims persist across Durable Object instance restarts and expire after ten minutes. MCP responses are accepted only from the same socket to which the corresponding request was sent. Raw event bodies are not logged.

## Identity boundary

\`X-Nexus-Node\` is an operator-asserted node label attached to the WebSocket connection. The relay enforces that \`event.source\` matches that connection label, preventing one connected socket from claiming another label inside an event. **This is not cryptographic per-device identity.** A shared \`DEVICE_TOKEN\` authorizes a connection but does not distinguish individual devices. Production multi-device trust requires a separately provisioned per-device credential, certificate, or signed enrollment identity.

Events must have timestamps within five minutes of the relay clock. Ensure device clocks are synchronized before connecting.

## Existing deployment facts

- Worker: \`gaia-genesis-device-relay\`
- Durable Object class: \`GaiaRelay\`
- Existing Durable Object namespace: \`8246d3f7e02b41a1bfedfbfcb26624b8\`
- Existing compatibility date: \`2026-11-19\`
- Required external secret names: \`DEVICE_TOKEN\` for \`/device\` and \`CHATGPT_TOKEN\` for \`/mcp\`.
- The live Cloudflare inventory currently reports **zero secret bindings** for this Worker. Provision the secrets through the approved secret manager before expecting either authenticated endpoint to work.

## Deployment safety

Use the Cloudflare Worker Script Content endpoint for a content-only update after CI, source review, and deployment authorization. That endpoint replaces module content without changing Worker configuration or metadata. Do not use a full script upload that omits existing bindings or secret configuration.

After deployment, read back Worker settings and deployment metadata, then verify \`/health\`, an authenticated device connection, MCP request/response compatibility, duplicate suppression across Durable Object restarts, and two-node NtoEther event delivery. A successful upload alone is not proof of mesh operation.
