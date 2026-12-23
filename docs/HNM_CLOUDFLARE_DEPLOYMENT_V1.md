# GAIA–NEXUS Hyperlink Mesh Cloudflare Edge Runtime

## Deployment receipt

- Worker: `gaia-nexus-hyperlink-mesh`
- Provider: Cloudflare Workers
- Version: `1.0.0`
- Deployment ID: `2d34bafd-04c1-4c99-9ca4-0e831ecfba2d`
- Worker version ID: `cf6f1f83-79d6-43c9-a122-d55cb9c4516c`
- Deployed: `2026-12-23T04:13:49.231242Z`
- Workers.dev URL: https://gaia-nexus-hyperlink-mesh.saytyarnornglorei.workers.dev
- Script upload, 100% deployment assignment, and workers.dev exposure were confirmed through the Cloudflare API.
- Service bindings were read back and confirmed for the capability gateway, message bus, and SOS mesh.

## Read-only API

- `GET /health` — runtime identity and health response.
- `GET /v1/registry` — node and edge registry.
- `GET /v1/graph` — same graph document.
- `GET /v1/nodes` — node inventory.
- `GET /v1/upstream/status` — invokes only the three upstream health/status paths through Cloudflare service bindings and returns sanitized status metadata.

All other methods are rejected. This Worker does not expose secrets, execute repository code, invoke project capabilities, or mutate the registry.

## Integration boundary

The HNM edge service is deployed and its service bindings are configured. The repository transport remains `nexus-mesh/2` receipt-only. Repository nodes with open registration PRs remain non-callable. The sequence anchor is intentionally marked dormant because its signing and validator trust configuration is not yet established.

## Verification status

Cloudflare confirmed the Worker script, deployment ID, active version, 100% traffic assignment, and all three service bindings. External HTTP smoke verification and upstream response checks are still pending; therefore this deployment is **deployed, not yet PRODUCTION_VERIFIED**.

## Reproduction

From this directory, after authenticating Wrangler to the intended Cloudflare account:

```bash
npx wrangler deploy --config wrangler.toml
```
