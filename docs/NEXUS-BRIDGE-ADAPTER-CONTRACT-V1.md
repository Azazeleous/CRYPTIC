# CRYPTIC — Nexus Bridge Runtime Adapter Contract v1

**Protocol:** `NEXUS-BRIDGE/1`  
**TDOC lineage:** `tdoc-net-secure-framework-0001§`, v2.5/v2.6 with proposed v2.6.1 bridge advancement  
**Status:** Design contract; not a claim that the broker, browser adapter, remote-desktop agent, signaling service, or TURN relay is deployed.

## 1. Fit with the existing CRYPTIC architecture

CRYPTIC already defines consent-bound device enrollment, mutual authentication, scoped grants, revocation, tamper-evident audit records, a capability-scoped SOS virtual computer, and a browser capability boundary. Nexus Bridge should compose those existing boundaries rather than create a second, weaker authorization path.

The bridge must not bypass:
- enrolled device identity and operator-approved certificates;
- exact resource scopes and bounded grants;
- one-use challenges and replay protection;
- signed revocation;
- fail-closed production gates;
- existing source/evidence distinctions.

A bridge adapter is a transport and orchestration integration. It does not become a new trust root, validator, governance authority, or host isolation mechanism.

## 2. Adapter interface

Each adapter implements the following logical operations:

| Operation | Required behavior |
|---|---|
| `describe()` | Return adapter ID, version, supported capabilities, and declared limitations |
| `health()` | Return measured readiness without fabricating success |
| `authorize(grant)` | Verify signature, audience, actor, device, target, resource, expiry, nonce, and revocation |
| `execute(task)` | Execute only the authorized operation in the task's isolated context |
| `revoke(session_id)` | Stop new work and terminate active session resources |
| `receipt(result)` | Emit a canonical, signed, hash-linked evidence record |

Adapters must reject unknown capability names, unknown schema versions, oversized payloads, stale timestamps outside the configured clock-skew bound, reused nonces, and unrecognized signing keys.

## 3. Worker adapters

### 3.1 Repository / Codex adapter

- Read only repositories explicitly named in the task.
- Write only to a task branch created from an observed base SHA.
- Use per-task workspace isolation and pinned toolchain/dependency versions.
- Run repository tests and record exact commands, exit status, tool versions, and artifact hashes.
- Open draft pull requests; never merge or deploy.
- No access to secrets, local user profiles, private browser cookies, router administration, Tailscale ACLs, or unrestricted host shell.

### 3.2 Chrome / browser adapter

The adapter may use Playwright or a connected browser-control interface. It must use a dedicated profile, enforce an origin allowlist, and require approval for consequential actions. CDP must remain loopback/private and authenticated. Never expose a debugging port publicly or copy cookies/session storage into task artifacts.

Page content and downloaded files are untrusted input. Prompt injection in a page, repository, issue, or build log cannot expand capabilities.

### 3.3 Remote-desktop adapter

Remote desktop is a distinct host capability, not an extension of browser access. The host agent must be enrolled, mutually authenticated, visible to the operator, and able to revoke the session locally.

Screen capture and input injection are separate grants:
- `desktop.screen.capture` — consented view stream;
- `desktop.input.inject` — explicit, time-bounded control grant.

A browser page cannot provide global OS input by itself. A native host agent is required and must validate each session-bound input message. No hidden screen capture, keylogging, unattended control, or shell access is implied.

### 3.4 WebRTC media adapter

- Signaling: authenticated WSS through the broker.
- STUN: ICE candidate discovery only.
- TURN: relay when direct ICE is blocked or relay-only policy is selected.
- Media: DTLS-SRTP; data channels: DTLS/SCTP.
- Credentials: short-lived TURN credentials minted by a trusted credential service, never stored in public source.
- Peer binding: broker-issued session ticket bound to actor, worker, enrolled devices, origin, and expiry.
- Failure: explicit `ICE_FAILED` or `TURN_UNAVAILABLE`; no plaintext fallback.

The ICE candidate list is routing data, not identity proof. TURN relaying is not authorization. The broker must authorize the session before signaling begins and bind the peer identities to the resulting DTLS connection.

## 4. Session contract

A session grant includes:
`iss`, `aud`, `sub`, `actor_id`, `worker_id`, `device_id`, `session_id`, `target_id`, `capabilities`, `resources`, `origin`, `iat`, `nbf`, `exp`, `jti`, `nonce`, `approval_id`, and `policy_version`.

Requirements:
- signed token (JWS or equivalent reviewed envelope);
- strict issuer and audience validation;
- one-use `jti`/nonce with durable replay tracking;
- short maximum TTL and bounded clock skew;
- exact origin, device, resource, and target match;
- revocation check before session establishment and during long-running sessions;
- no bearer token in URL query strings, browser history, referrer headers, or logs.

## 5. Network placement

The Nexus broker remains on an enrolled management host or private service network. It must not expose a generic command endpoint to the internet. Public entry pages may reach only a narrowly scoped authenticated session-entry service.

For WebRTC, expose only the required signaling and TURN service surfaces. A TURN deployment must:
- use authenticated, time-limited credentials;
- set allocation, bandwidth, and connection limits;
- rate-limit authentication and allocation attempts;
- restrict relay port ranges and monitor abuse;
- use TLS for TCP/TLS relay paths;
- rotate the credential-signing secret outside source control;
- log allocation metadata without recording media payloads.

Do not confuse STUN (candidate discovery) with TURN (relay). Do not embed static TURN usernames/passwords in a client bundle.

## 6. Evidence and error states

Every task records:
- task/session/request IDs and actor/worker/device identities;
- requested and granted capabilities;
- exact target and origin;
- policy and adapter versions;
- input/output SHA-256 digests where applicable;
- start/end time, result state, and structured error code;
- previous receipt hash, current receipt hash, and signer reference.

Minimum states: `REQUESTED`, `AUTHORIZED`, `DENIED`, `RUNNING`, `SUCCEEDED`, `FAILED`, `REVOKED`, `EXPIRED`, `NEEDS_REVIEW`. No adapter may translate an unavailable external service into a synthetic `SUCCEEDED`.

## 7. Threat model and fail-closed rules

| Threat | Required control |
|---|---|
| Stolen/expired grant | short TTL, one-use nonce, revocation and audience checks |
| Prompt injection in page/repo | data/instruction separation; capabilities never derived from content |
| CDP exposure | loopback/private binding, authentication, dedicated profile |
| Unauthorized desktop control | device enrollment, visible consent, distinct input grant |
| TURN credential theft | short-lived credentials, scoped relay allocation, rotation |
| Replay/signaling hijack | signed session binding, monotonic sequence, nonce, peer identity checks |
| Public page compromise | public surface has no broker admin authority or secrets |
| Receipt tampering | signed hash chain plus independent checkpoint/anchor |

## 8. Verification plan

Before production promotion, add tests for:
- malformed, expired, wrong-audience, wrong-origin, wrong-device, revoked, and replayed grants;
- scope escalation and cross-task workspace access;
- CDP listener bound to loopback only;
- browser origin allowlist and consequential-action approval;
- desktop capture/input capability separation and immediate revocation;
- STUN-only versus TURN-relayed ICE success;
- TURN credential expiry, allocation limits, relay failure, and rate limiting;
- DTLS identity/session binding and ICE restart;
- receipt-chain tampering and independent checkpoint mismatch.

A loopback test does not prove multi-host interoperability. A successful ICE connection does not prove authorization. A code test does not prove production key custody or secure deployment.

## 9. Implementation sequence

1. Reuse existing enrollment/grant/revocation primitives.
2. Add schema validation and the adapter registry.
3. Add a read-only repository worker and draft-PR adapter.
4. Add allowlisted Chrome navigation and evidence capture.
5. Add a read-only remote desktop session with visible consent.
6. Add separately gated desktop input.
7. Add WSS signaling, STUN discovery, and authenticated TURN relay.
8. Complete independent review, multi-host tests, revocation drills, and signed production evidence.

**Promotion rule:** the feature remains `DESIGN_ONLY` until code, tests, independent review, and external deployment evidence satisfy the gates. Directory or documentation presence is not implementation evidence.

## Related architecture

- [Gaia Nexus Bridge Federation v1](https://github.com/machackabook/Gaia-The-Nexus-Generation/blob/main/docs/NEXUS-BRIDGE-FEDERATION-V1.md)
- [Public repository map](https://github.com/machackabook/Gaia-The-Nexus-Generation/blob/main/docs/NEXUS-BRIDGE-REPOSITORY-MAP-V1.json)

## Standards and browser references

- [RFC 8445 — ICE](https://www.rfc-editor.org/rfc/rfc8445.html)
- [RFC 8489 — STUN](https://www.rfc-editor.org/rfc/rfc8489.html)
- [RFC 8656 — TURN](https://www.rfc-editor.org/rfc/rfc8656.html)
- [RFC 8835 — WebRTC transports](https://www.rfc-editor.org/rfc/rfc8835.html)
- [MDN — getDisplayMedia() security and permission model](https://developer.mozilla.org/en-US/docs/Web/API/MediaDevices/getDisplayMedia)

The standards references describe transport and browser behavior; they do not replace CRYPTIC enrollment, grants, peer binding, or production gates.
