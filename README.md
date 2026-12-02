# CRYPTIC

CRYPTIC is a source-grounded, extensible model and runtime. This repository is its canonical architecture, implementation, evidence, and operational record.

## Principles

- Evidence before claims: distinguish proposed, implemented, tested, integrated, and production-verified.
- Provenance on every ingested observation: source, retrieval time, schema, integrity digest, and verification state.
- Least privilege: enrolled devices, scoped capabilities, explicit grants, auditability, and revocation.
- Local-first where practical: local models and public endpoints can operate without provider keys; protected services still require authorization.
- Remedy-driven reliability: classify, match a remedy, apply within policy, independently verify, and document. Unknown remedies are proposals until tested.
- Reproducibility: pin dependencies and model/data revisions; checksum artifacts and record experiments.
- Safe extension absorption: inspect, describe, sandbox, test, review permissions, then register. Learning code does not grant privileges.
- Measurable coverage: “all assets/networks/extensions” is a coverage objective measured against explicit inventories, never an unsupported completeness claim.

## Repository map

| Directory | Responsibility |
|---|---|
| `docs` | architecture, requirements, decisions, security, API, operations, research |
| `src` | core runtime, ingestion, normalization, verification, reasoning, learning |
| `adapters` | market, chain, exchange, model, storage, device, and protocol connectors |
| `models` | model interfaces, training, evaluation, inference, registry |
| `extensions` | manifests, adapters, sandboxing, extension tests |
| `storage` | chunk store, manifests, indexes, backends, recovery |
| `error-correction` | GF(256), Reed–Solomon, QC-LDPC, Berlekamp–Welch, reverification |
| `mining` | finite-window four-lane SHA-256 reference miner, reversible barrel-roll framing, and scheduler |
| `cryptography/pq` | ML-KEM/ML-DSA suite selection and provider boundary |
| `device` | enrollment, assistant, discovery, BLE, device bridges |
| `sos` | capability-scoped virtual computer, virtual filesystem, fixed command interpreter, and process records; hard OS isolation remains open |
| `web` | operator application, visual computer, canvas, assets |
| `tests` | unit, integration, conformance, security, recovery, property tests |
| `ops` | deployment, observability, backup, restore, maintenance |
| `scripts` | reproducible developer and maintenance commands |
| `configs` | validated example configuration; never secrets |

## Current status

The four-lane reference miner, reversible barrel-roll framing, post-quantum suite architecture, supervised whole-request HTTP transport, GCF/1–HCCGN-WORK/1 consensus reference stack, and Phase 5 signed extension/SOS foundation are integrated with deterministic tests. The SOS implementation verifies publisher-signed manifests, scoped signed grants, virtual filesystem operations, revocation, and tamper-evident audit records; it does not execute extension artifacts or claim hard OS process isolation. External trust-root, anti-rollback, live validator, and durability gates remain fail-closed. The miner is not a coin-specific consensus adapter or production pool client. PQ algorithms are selected, but a vetted provider, official vectors, protected key lifecycle, and runtime interoperability remain follow-on gates. Directory creation does not imply implementation. See the capability ledger, roadmap, mining architecture, and verification policy.

## Device identity foundation

Phase 6 adds consent-bound device enrollment and mutual authentication: device-signed consent requests, operator-approved certificates, signed host/device challenge-response, read-only capability grants, exact resource scopes, bounded sessions, one-use challenges, signed revocation, and auditable authorization decisions. Live network/BLE/home-automation adapters, platform keystore integration, hardware attestation, key rotation, and multi-device interoperability remain open.

## Security

Never commit API tokens, private keys, seed phrases, passwords, device credentials, or private user data. Use OS credential stores or explicitly configured secret providers. All device and filesystem access must be enrolled, scoped, logged, and revocable.


Production-gate adapters are available for signed GOD decisions, independent HTTPS sequence anchoring, separate GAIA-JUSTICE policy/evidence providers, and mTLS remote Ed25519 signing. These are deployable integration clients; no live authority or production service is implied. See docs/PRODUCTION_GATES_RUNBOOK.md for the five external activation gates and required evidence. The public [machackabook/G.O.D. integration contract](https://github.com/machackabook/G.O.D./blob/main/docs/CRYPTIC-PRODUCTION-GATE-INTEGRATION.md) documents the browser-capability boundary; that repository is not the authoritative GOD policy service and does not grant `gcf.consensus.propose`.


## Model tenancy and QoS foundation

The CRYPTIC tenant lease and QoS reference controller is available in `src/mining/tenant_qos.py`; `src/mining/tenant_ledger.py` provides the append-only event journal; and `src/mining/tenant_contracts.py` adds Ed25519-signed contract persistence, restart recovery, tenant-scoped request idempotency and tamper-checked usage receipts. `src/mining/model_runtime.py` provides a digest-pinned Ollama adapter and inference service, while `src/mining/tenant_api.py` exposes an mTLS-authenticated WSGI API. Conformance coverage is in `tests/test_tenant_qos.py`, `tests/test_tenant_ledger.py`, `tests/test_tenant_contracts.py`, `tests/test_model_runtime.py`, and `tests/test_tenant_api.py`; design/activation gates are in `docs/CRYPTIC_MODEL_TENANCY_QOS_V1.md`. These are single-process reference implementations. Live Ollama verification, TLS-gateway deployment, assistance dispatch, pricing/billing reconciliation, a distributed capacity allocator, independent ledger-head anchoring, and production security review remain open.
