# Hyperlink Mesh Runtime Primitives v1

## Scope

This is the first executable control-plane layer for HNM. It provides:
- Draft 2020-12 node-manifest validation.
- Fail-closed ADAM five-gate admission evaluation.
- Capability route resolution using registered state, integration evidence, node health, capability status, endpoint authentication, and principal scopes.
- Stable SHA-256 event idempotency keys over canonical JSON.

## Security boundary

Route resolution is metadata-only. It does not call endpoints, run remote code, execute repository workflows, or grant privileges. A resolved route is a candidate for a separately authorized transport adapter. The caller must still perform authenticated transport, replay protection, bounded retries, receiver-side validation, and independent receipt verification.

Unknown nodes, unregistered nodes, unverified capabilities, unhealthy nodes, insufficient scopes, and endpoints without an approved authentication mode are denied.

## ADAM gate contract

All five values must be the boolean value `true`:
- authorization
- capacity
- verification
- boundary
- provenance_privacy

Missing, false, or non-boolean values deny admission.

## Verification

Run:

```bash
python -m pip install "jsonschema>=4.23,<5"
python -m unittest discover -s tests -v
```

The unit suite covers schema acceptance/rejection, default-deny ADAM admission, scoped route resolution, unhealthy/unknown-node denial, and deterministic idempotency keys.

## Status

Implemented and unit-tested only after the corresponding CI run passes on the exact commit. This module is not a deployed router and does not establish production integration.
