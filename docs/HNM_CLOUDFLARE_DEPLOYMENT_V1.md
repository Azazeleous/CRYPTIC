# GAIA–NEXUS Hyperlink Mesh Cloudflare Edge Runtime

## Current deployment receipt

- Worker: `gaia-nexus-hyperlink-mesh`
- Provider: Cloudflare Workers
- Version: `1.0.1`
- Deployment ID: `b95d86a8-489c-4865-bf41-56a3a71e2e74`
- Worker version ID: `e62447c8-b7e9-47c2-883d-6d927e30376f`
- Deployed: `2026-12-23T04:21:02.496166Z`
- Traffic assignment: 100%
- Workers.dev URL: https://gaia-nexus-hyperlink-mesh.saytyarnornglorei.workers.dev
- Workers.dev exposure: enabled; preview URLs remain disabled.
- Cloudflare API read-back confirmed the deployment, 100% traffic assignment, and service bindings.

## Read-only API

- `GET /health` — runtime identity and health response.
- `GET /v1/registry` — node and edge registry.
- `GET /v1/graph` — same graph document.
- `GET /v1/nodes` — node inventory.
- `GET /v1/upstream/status` — invokes only the three upstream health/status paths through Cloudflare service bindings and returns sanitized status metadata.

All other methods are rejected. This Worker does not expose secrets, execute repository code, invoke project capabilities, or mutate the registry.

## Integration boundary

The HNM edge service is deployed and its service bindings are configured. The repository transport remains `nexus-mesh/2` receipt-only. Six repository identity manifests are merged; all six remain non-callable until capability contracts and independent ADAM evidence are complete. The sequence anchor remains dormant because signing and validator trust configuration is not established.

## Verification status

Cloudflare confirmed the Worker script, deployment ID, active version, 100% traffic assignment, workers.dev exposure, and all three service bindings. External HTTP smoke verification and upstream response checks are still pending; therefore this is **deployed, not yet PRODUCTION_VERIFIED**.

The available web/runtime inspection path in this session could not complete an external HTTP request to the workers.dev hostname. A client-side smoke check is required before promoting the service to production-verified.

## Reproduction

From this directory, after authenticating Wrangler to the intended Cloudflare account:

```bash
npx wrangler deploy --config wrangler.toml
```
