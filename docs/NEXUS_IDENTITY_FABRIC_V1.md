# NEXUS Identity Fabric — Architecture & Delivery Contract

Status: PROPOSED / DESIGN-ONLY until implementation gates pass.
Owners: Azazeleous (architecture); machackabook (operations).

## Mission
Coordinate passkeys, hardware security keys, device trust, credential rotation, session revocation, recovery and auditable evidence across Windows, ChromeOS/Linux, Android/Termux and supported web services. No plaintext secrets belong in Git.

## Security invariants
1. Never commit passwords, private keys, seed phrases, TOTP seeds, recovery codes, cookies, bearer tokens or private user data.
2. Passkeys are relying-party-scoped public-key credentials, not passwords. Revocation occurs at each relying party or identity provider; no universal global revoke command exists.
3. Prefer passkeys and phishing-resistant MFA. Rotate a password only when required by policy, suspected compromise, recovery or provider controls.
4. Never revoke the last working recovery path. Verify two independent hardware keys and a recovery method before destructive revocation.
5. FIDO2/WebAuthn NFC keys are authenticators. NFC is a transport, not a separate factor. BLE is presence telemetry only unless a separately reviewed cryptographic challenge-response protocol is implemented. RSSI/device address alone is not authentication.
6. Detect actual platform capabilities: Android Keystore/StrongBox, Windows CNG/TPM, platform WebAuthn authenticators and supported Linux/ChromeOS hardware-backed stores. Never claim hardware protection when unavailable.
7. Provider operations must be capability-declared. Unsupported password changes, passkey enumeration, session invalidation or revocation return UNSUPPORTED, never false success.
8. Fail closed on unknown devices, failed attestation, stale inventory, provider API failure or unverified recovery state.

## Architecture
Operator approval and policy
  -> Identity Orchestrator
  -> Provider adapters (OIDC / SCIM / WebAuthn / provider APIs)
  -> Device Trust Registry
  -> Platform keystore / TPM / StrongBox
  -> FIDO2 NFC security keys + separately stored recovery key
  -> BLE presence signal (non-authoritative)
  -> Append-only redacted evidence ledger

## Rotation transaction
1. Classify trigger: policy, provider alert, suspected exposure, device loss or operator request.
2. Freeze risky automation; snapshot provider/device inventory using metadata only.
3. Verify operator authorization using an existing passkey and independent hardware key.
4. Verify two recovery paths. If absent, stop and request enrollment.
5. Generate a unique password only when the provider requires one. Keep it in an approved OS/hardware-backed secret manager; never print or log it.
6. Update the provider through its supported API or guided user flow; verify success with a fresh authenticated check.
7. Revoke targeted sessions/tokens and compromised authenticators using provider-native APIs. Preserve a known-good path until replacements work.
8. Enroll replacement passkeys on each trusted device through its platform WebAuthn flow. A server cannot silently manufacture a device-bound passkey on another device.
9. Verify NFC key challenge-response, independent recovery, device status and provider session state.
10. Retire superseded authenticators only after all gates pass. Append a signed, redacted receipt.

## State machine
DISCOVERED -> AUTHORIZED -> RECOVERY_VERIFIED -> STAGED -> PROVIDER_UPDATED -> NEW_FACTORS_VERIFIED -> OLD_FACTORS_REVOKED -> COMMITTED.
Any failure -> HOLD / RECOVERY / HUMAN_REVIEW.

A staged, simulated, unsupported or API-unavailable operation is never recorded as completed.

## Factor policy
- Primary: WebAuthn/FIDO2 passkey, preferably device-bound where supported.
- Hardware backup: two separately stored FIDO2 security keys.
- Local unlock: platform biometric/PIN protects the authenticator; it is not transmitted to the server.
- Optional TOTP: separately protected compatibility/recovery fallback.
- BLE: presence/risk signal only; signal loss alone must not trigger destructive revocation.
- Recovery: offline recovery codes or provider-approved recovery process, stored separately and tested.

## Repository ownership
| Component | Owner |
|---|---|
| Canonical policy, threat model, provider-neutral lifecycle | Azazeleous/CRYPTIC |
| Discovery, provenance, license and capability review | Azazeleous/The-Golden-Atlas-Forge |
| System integration map | Azazeleous/OMNI-KERNEL-The-Oracle-Singularity |
| Append-only redacted receipts | machackabook/NEXUS-SENTINEL-LEDGER |
| Allowlisted cross-repo dispatch | machackabook/nexus-repo-sync |
| Isolated browser conformance tests | machackabook/playwright-mcp |

## Provider adapter contract
Declare supported operations, required scopes, rate limits, revocation semantics, idempotency, sandbox support and limitations. Never assume universal provider support.

## Redacted evidence schema
{
  "schema": "nexus.identity.event.v1",
  "event_id": "random-uuid",
  "occurred_at": "RFC3339",
  "subject_ref": "opaque-provider-subject",
  "device_ref": "opaque-device-id",
  "provider": "provider-id",
  "operation": "enroll|rotate|revoke|verify|recover",
  "credential_kind": "passkey|security_key|session|password",
  "result": "proposed|staged|verified|failed|unsupported|review",
  "policy_version": "semver",
  "evidence_digest": "sha256",
  "secret_material_present": false
}

## Delivery gates
G0 threat model, data classification, provider inventory and authorization matrix reviewed.
G1 unit tests, schema validation, secret scanning and dependency review pass.
G2 provider contract tests labelled as tests; no real account mutation.
G3 sandbox proves enrollment, revocation and recovery semantics.
G4 operator-supervised pilot on one non-critical account with two recovery keys.
G5 multi-device rollout with signed receipts, rollback evidence and independent review.
Production status requires observed evidence. This document does not change credentials.

## Five next builds
1. NEXUS Identity Control Plane — provider adapter registry, policy engine, approval workflow and lifecycle state machine.
2. Hardware Key Enrollment Station — guided FIDO2/NFC registration, two-key verification, device inventory and recovery drill.
3. Device Attestation & Trust Registry — Windows TPM, Android Keystore/StrongBox and platform authenticator capability reporting.
4. Credential Exposure Sentinel — secret scanning, provider alerts, suspicious-session intake, quarantine and human-approved response.
5. Identity Recovery & Continuity Vault — offline recovery material, encrypted backup metadata, key rotation drills and tested restoration.

## External project intake
Review license, maintenance, provenance, dependencies, advisories, API stability, platform support and tests. Import pinned dependencies or interfaces only after review. Never execute discovered code automatically.

## Non-goals
No promise of universal password rotation, global passkey revocation, silent remote passkey creation, guaranteed BLE distance or immunity from malware.


## Additional implementation tracks from the initial roadmap

These are delivery surfaces, not claims of existing runtime capability:

- SS-Block multi-platform bootstrap: guarded setup for Termux, Windows and Chromebook, with platform detection and no destructive defaults.
- Nexus credential lifecycle daemon: event-driven orchestration with explicit policy, dry-run planning, approval gates and provider adapter contracts.
- Hardware key enrollment UI: operator-guided FIDO2/NFC registration, device inventory, replacement and recovery drills.
- Secure storage bridge: platform-specific keystore adapters with capability detection and no plaintext export to logs or repository files.
- Rotate Everything command: a plan-first command that enumerates supported providers and presents a reviewable transaction plan; it must not imply universal support or execute destructive operations without approval.

## Five additional recommended builds

6. **Provider Compatibility & Revocation Matrix** — continuously test documented provider capabilities, scopes, rate limits, passkey/session revocation semantics and recovery limitations; publish a machine-readable compatibility report.
7. **Passkey Conformance Lab** — isolated WebAuthn test relying parties, browser/device matrix, enrollment/re-authentication/revocation tests and regression evidence; never use production credentials.
8. **BLE Presence Guardian Test Harness** — threat-model and test proximity spoofing, relay, replay, address randomization and signal instability. BLE remains a non-authoritative risk signal unless a separately reviewed cryptographic protocol is proven.
9. **Identity Supply-Chain Attestation** — SBOM, dependency pinning, signed build provenance, release verification and secret scanning for identity components and their workflows.
10. **Identity Operations Observatory** — privacy-preserving dashboard for device enrollment state, provider adapter health, rotation transaction stages, recovery readiness, failed revocations and signed evidence receipts.

Recommended sequence: compatibility matrix -> conformance lab -> control plane pilot -> enrollment station -> recovery vault -> supply-chain attestation -> observatory. Keep BLE testing isolated and non-authoritative until its threat model passes review.


# PHASE X — GOD / APEX / ADAM GOVERNED ENHANCEMENT MODE

**Policy precedence:** This addendum governs Phase X and supersedes any earlier lifecycle language in this document that could be interpreted as permission to rotate, revoke, delete, disable, replace, invalidate or otherwise mutate credentials, sessions, authenticators or recovery methods.

## X.0 Absolute operating boundary
Phase X is enhancement-only. It may inspect, document, validate, test in isolated synthetic environments, improve security controls, add observability, harden build pipelines and prepare proposals. It MUST NOT change live identity-provider state.

Explicitly prohibited in Phase X:
- Password or secret rotation, reset or replacement.
- Session, token, passkey, authenticator, hardware-key or recovery-factor revocation/deletion/disablement.
- Account lockout, forced sign-out, recovery-channel changes or device de-registration.
- Automatic enrollment or issuance of credentials.
- Any destructive remediation, cleanup, quarantine action against live identity state, or provider write call.

No exception is implied by a CLI flag, webhook, risk score, BLE signal, device event, GitHub workflow, operator convenience or previous approval. No revocation operation is in scope. Existing credentials and recovery paths remain untouched.

## X.1 Constitutional governance chain
GOD is the governing authority over identity, justice, computation, consensus, value, security, governance and accountability. Its live policy is private and authoritative; this repository records policy interfaces and references, not private policy contents or secrets.

Every proposed Phase X enhancement follows:

GOD active policy and authority
-> APEX VALIDATOR independent validation
-> ADAM Observe -> Propose -> Validate -> Promote
-> GCF finality
-> HCCGN proof
-> justice check
-> EVE independent verification / dissent
-> append-only Ledger evidence.

ADAM may commit only when all required predicates are independently established: GOD authority AND APEX approval AND GCF finality AND HCCGN proof AND justice. Any missing, stale, ambiguous, unauthenticated or failed predicate blocks promotion. APEX may reject invalidity; it cannot manufacture authority, evidence, finality or validity. EVE preserves independent verification and dissent; it does not silently waive a failed gate.

## X.2 ADAM state machine and permissions
- OBSERVE: read-only inventory, source inspection, telemetry review and capability detection.
- PROPOSE: generate a versioned proposal with scope, threat model, expected benefit, dependencies, risk, tests, rollback/disable plan and evidence requirements.
- VALIDATE: APEX verifies policy authority and activation, proposer legitimacy, source/provenance, hashes, signatures, capabilities, security, justice, reproducibility and evidence completeness. GCF/HCCGN requirements are checked by their designated authorities.
- PROMOTE: documentation or non-destructive enhancement may be promoted only after every mandatory gate passes and ADAM records the authorized commitment.

Planning permission is not execution permission. Phase X promotion permission is limited to non-destructive artifacts and controls. It never grants live credential-mutation permission.

## X.3 GOD policy integrity and amendments
Use the active GOD policy identifier, version, signature/key reference, activation boundary and digest as verification metadata. Do not copy private GOD policy, keys, tokens or protected material into GitHub. Reject expired, inactive, untrusted or predecessor-mismatched policy. Amendments require authenticated authority, explicit future activation, monotonic sequence and predecessor linkage. Never rewrite finalized commitments or backdate policy activation.

## X.4 Enhancement backlog
Permitted work includes:
1. Identity Control Plane in read-only / proposal-only mode.
2. Hardware Key Enrollment Station UX and conformance tests using synthetic test identities only; no production enrollment.
3. Device Attestation & Trust Registry that records capability and verification status without changing device or provider state.
4. Credential Exposure Sentinel that detects and reports, but does not automatically revoke, rotate, lock or disable.
5. Identity Recovery & Continuity Vault design, metadata inventory and offline drill procedures using test material only.
6. Provider Compatibility Matrix, Passkey Conformance Lab, BLE threat-model harness, SBOM/provenance verification and privacy-preserving Observatory.
7. CI/CD hardening, secret scanning, least-privilege workflows, signed evidence and tamper-detection tests.

## X.5 Evidence and ledger contract
Every proposal and gate result receives an append-only, redacted receipt: policy reference/version/digest, proposal digest, source commit and provenance, validator identity reference, gate verdicts, evidence digests, timestamp, and final state. Never record credentials, tokens, recovery codes, private keys, raw assertions or private GOD policy. Distinguish NOT_CHECKED, PASS, FAIL, UNKNOWN and NOT_APPLICABLE. UNKNOWN is never PASS. Documentation alone never proves runtime implementation.

## X.6 Fail-closed verdicts
GOD policy unavailable or unverifiable -> DENY.
APEX rejection or missing validation -> DENY.
Missing GCF finality, HCCGN proof or justice predicate -> HOLD / QUARANTINE.
EVE dissent or independent verification failure -> HOLD for review.
Ledger append/signature/checkpoint failure -> HOLD; preserve existing evidence.
No component may bypass, downgrade, self-approve or silently override a failed gate.

## X.7 Scope statement
This is a governance and security architecture update only. It does not assert that GOD policy was fetched, cryptographically verified, or committed to ADAM in this GitHub operation. It does not assert that any gate passed, any runtime service was deployed, or any production identity was modified. The live GOD policy remains the authority for any future decision.
