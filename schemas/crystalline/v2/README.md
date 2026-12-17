# Crystalline v2 decision contract

This directory contains the corrected ADAM decision wire contract.

## Why v2 exists

The merged v1 schema remains preserved as historical material. Before any runtime deployment, v2 supersedes it because v1 did not require evidence levels, evidence references, or an environment binding, and allowed DENY/QUARANTINE decisions without reason codes.

## Required bindings

- Exact policy, candidate, and parent-root digests.
- Exact environment profile ID, version, and manifest digest.
- Requested, granted, and denied capability sets.
- Required evidence levels and evidence references.
- A signed decision with issue and expiry timestamps.

## Conditional constraints

- ALLOW requires at least one granted capability and at least one evidence reference.
- DENY and QUARANTINE grant no capabilities and require at least one reason code.
- Every decision declares at least one required evidence level.

## Validation

```sh
python -m pip install "jsonschema>=4.23,<5"
python -m unittest tests.unit.test_crystalline_decision_v2 -v
```

JSON Schema does not verify Ed25519 signatures, trust-store status, timestamp ordering, capability-set relationships, replay protection, or the truth of evidence references. Those remain evaluator and independent-verifier responsibilities.

No runtime admission authority is implemented by this schema alone.
