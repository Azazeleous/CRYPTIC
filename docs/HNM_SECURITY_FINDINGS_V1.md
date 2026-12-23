# HNM Security Findings — Service Authentication Boundary

## Finding

The currently deployed `cryptic-capability-gateway` and `cryptic-message-bus` expose token-minting routes that gate requests using an allowed `Origin` header. An HTTP Origin header is caller-controlled outside browser enforcement and is not proof of a workload identity.

The capability gateway's token mint route accepts caller-provided node/scope claims after the origin check. The message bus token route similarly mints a short-lived publish token after the origin check. The publish and verify routes check token integrity and expiry, but that does not independently establish that the caller was an authorized workload.

## HNM response

- HNM currently uses Cloudflare service bindings to call only the upstream `GET /v1/status` and `GET /health` paths.
- HNM does not call token-minting routes, publish messages, submit envelopes, or execute repository capabilities.
- No capability is advertised as callable in the HNM registry.
- The ADAM authorization gate remains DENY for cross-project execution until workload identity and capability grants are independently verified.

## Required remediation before dispatch is enabled

1. Add a workload-authenticated service-token path using Cloudflare Access service tokens, mTLS, or a rotated high-entropy shared secret stored only as Worker secrets.
2. Bind the authenticated principal to an allowlisted node identity and server-side capability scopes; do not accept caller-selected privilege claims.
3. Add replay protection for token IDs/nonces, bounded token TTL, clock-skew policy, and revocation.
4. Add per-capability request/response schemas, payload limits, rate limits, concurrency limits, and timeouts.
5. Require receiver-side authorization and signed receipts; independently verify receipts before recording success.
6. Test unauthorized, expired, replayed, wrong-scope, oversized, and revoked requests.
7. Roll out additively first; do not break existing consumers or rotate existing secrets without an owner-reviewed migration plan.

## Status

This is a source-inspection finding, not an assertion that an exploit occurred. The HNM edge deployment remains read-only and does not rely on the Origin-only token routes. The full capability network remains blocked until this boundary is remediated and independently tested.
