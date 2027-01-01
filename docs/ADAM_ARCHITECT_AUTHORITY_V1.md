# ADAM Architect Authority v1

**Nexus identity:** `137451921129154222`  
**Architect key ID:** `ROOT_AZAZEL_GODMODE_SIGMA_9`  
**Enrollment state:** designated; cryptographic public key not yet enrolled.

## Meaning

This is the canonical Architect authority identifier for NEXUS / CRYPTIC / ADAM gate policy. It identifies the authority principal whose signed approvals may authorize eligible operations.

The identifier is not itself a secret, password, API token, or signature. Anyone can copy a string. Therefore no gate may approve a request merely because it contains this key ID.

## Approval protocol

1. A requester submits a canonical request containing operation, exact target repository/ref, requested scope, request digest, nonce, issue time and expiry.
2. ADAM issues or validates a fresh challenge.
3. The Architect signs the canonical challenge using the enrolled Ed25519 private key held on an Architect-controlled device or hardware-backed keystore.
4. The verifier checks the signature against the enrolled public key, exact request digest, scope, target, nonce, expiry and revocation status.
5. Mandatory safety, provenance, tests, secret scanning and independent verification gates still run.
6. ADAM records APPROVED or REJECTED with a signed, append-only evidence receipt.
7. Execution is separately recorded as EXECUTED_UNVERIFIED, then VERIFIED only after observed postconditions.

## Authority flags

- `supreme_access=true`: authority to approve eligible privileged operations, not a bypass of mandatory controls.
- `autopoiesis=true`: permits governed self-improvement proposals and bounded execution.
- `infinite_capacity=true`: expansion intent only; actual resource quotas and hardware limits remain enforced.
- `osmosis_threshold=0.942`: reserved policy parameter. It has no gate effect until a measurable quantity, units, aggregation window, calibration procedure and failure behavior are specified.

## Required invariants

- Deny by default if signature verification or enrollment is absent.
- Bind every signature to one request digest and one explicit scope.
- Reject replay, expiry, scope escalation, target substitution and unknown algorithms.
- Never place the private key in Git, CI variables exposed to jobs, model prompts, chat, logs or repository artifacts.
- Key rotation and revocation require a separately audited enrollment change.
- Architect approval cannot convert failed evidence into a pass or declare unobserved execution verified.

## Current implementation status

This commit records the canonical policy and authority identifier. It does **not** enroll a public key or activate live cryptographic approval in runtime gates. Runtime enforcement must be implemented and tested against the enrolled public key before the status can become ACTIVE.
