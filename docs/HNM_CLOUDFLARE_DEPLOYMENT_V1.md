# GAIA–NEXUS Hyperlink Mesh Cloudflare Edge Runtime

## Current deployment receipt

- Worker: `gaia-nexus-hyperlink-mesh`
- Provider: Cloudflare Workers
- Version: `1.0.2`
- Deployment ID: `a0771178-f6f0-4c7a-a658-e053b60b9dc0`
- Worker version ID: `dc11cc5b-6223-46ba-9291-b92d4788b1a7`
- Source merge commit: `1b51f128a9d75e2aa3db43b1bb19802058dce588`
- Deployed: `2026-12-23T04:27:22.362329Z`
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

All other methods are rejected. This Worker does not expose secrets, execute repository code, invoke project capabilities, or mutate the registry. The registry explicitly declares dispatch disabled and capability exchange blocked pending workload-authentication hardening.

## Live smoke verification

GitHub Actions workflow `HNM upstream health verification`, run `51247055643`, completed successfully against the deployed workers.dev URL:
- `GET /health` passed.
- `GET /v1/registry` passed.
- Capability gateway health probe passed.
- Message bus health probe passed.
- SOS mesh health probe passed.

The smoke run used the deployed v1.0.2 Worker after Cloudflare confirmed the 100% deployment assignment and bindings.

## Integration boundary

Six repository identity manifests are merged; all six remain non-callable until capability contracts and independent ADAM evidence are complete. The sequence anchor remains dormant because signing and validator trust configuration is not established. The current repository-dispatch protocol remains receipt-only.

## Production status

The HNM read-only edge service is **deployed and smoke-verified**. The full multi-project capability network is **not yet PRODUCTION_VERIFIED**: workload authentication, principal-bound scopes, replay protection, signed receipts, end-to-end delivery, per-node ADAM evidence, and rollback testing remain required.

## Reproduction

From this directory, after authenticating Wrangler to the intended Cloudflare account:

```bash
npx wrangler deploy --config wrangler.toml
```
