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
| `mining` | Bitcoin SHA-256d engine, Bitcoin Core solo-mining adapter, managed local-node supervisor, receipts, four-lane reference miner, and scheduler |
| `cryptography/pq` | ML-KEM/ML-DSA suite selection and provider boundary |
| `device` | enrollment, assistant, discovery, BLE, device bridges |
| `sos` | capability-scoped virtual computer, virtual filesystem, fixed command interpreter, and process records; hard OS isolation remains open |
| `web` | operator application, visual computer, canvas, assets |
| `tests` | unit, integration, conformance, security, recovery, property tests |
| `ops` | deployment, observability, backup, restore, maintenance |
| `scripts` | reproducible developer and maintenance commands |
| `configs` | validated example configuration; never secrets |

## Current status

The four-lane reference miner, Bitcoin SHA-256d scanner, Bitcoin Core solo-mining package, reversible barrel-roll framing, post-quantum suite architecture, supervised whole-request HTTP transport, GCF/1–HCCGN-WORK/1 consensus reference stack, and Phase 5 signed extension/SOS foundation are integrated with deterministic tests. The SOS implementation verifies publisher-signed manifests, scoped signed grants, virtual filesystem operations, revocation, and tamper-evident audit records; it does not execute extension artifacts or claim hard OS process isolation. External trust-root, anti-rollback, live validator, and durability gates remain fail-closed. The Bitcoin Core solo runtime uses `getblocktemplate` and `submitblock` directly; it does not use a pool or Stratum. Bitcoin Core remains the consensus authority. The package can supervise an installed local `bitcoind`, but does not bundle the Bitcoin Core binary or blockchain database. Mainnet acceptance still requires a real synchronized node and operational verification. PQ algorithms are selected, but a vetted provider, official vectors, protected key lifecycle, and runtime interoperability remain follow-on gates. Directory creation does not imply implementation. See the capability ledger, roadmap, mining architecture, and verification policy.

## Device identity foundation

Phase 6 adds consent-bound device enrollment and mutual authentication: device-signed consent requests, operator-approved certificates, signed host/device challenge-response, read-only capability grants, exact resource scopes, bounded sessions, one-use challenges, signed revocation, and auditable authorization decisions. Live network/BLE/home-automation adapters, platform keystore integration, hardware attestation, key rotation, and multi-device interoperability remain open.

## Security

Never commit API tokens, private keys, seed phrases, passwords, device credentials, or private user data. Use OS credential stores or explicitly configured secret providers. All device and filesystem access must be enrolled, scoped, logged, and revocable.


Production-gate adapters are available for signed GOD decisions, independent HTTPS sequence anchoring, separate GAIA-JUSTICE policy/evidence providers, and mTLS remote Ed25519 signing. These are deployable integration clients; no live authority or production service is implied. See docs/PRODUCTION_GATES_RUNBOOK.md for the five external activation gates and required evidence. The public [machackabook/G.O.D. integration contract](https://github.com/machackabook/G.O.D./blob/main/docs/CRYPTIC-PRODUCTION-GATE-INTEGRATION.md) documents the browser-capability boundary; that repository is not the authoritative GOD policy service and does not grant `gcf.consensus.propose`.


## Riemannian Field Model

The additive geometry package in `src/geometry` provides a validated 3D positive-definite metric, finite-difference Christoffel symbols, fixed-step RK4 geodesics and exponential maps, the Gaussian-sine scalar field, the Laplace–Beltrami operator, and a deterministic multi-resolution spatial hash grid. See `docs/RIEMANNIAN_FIELD_MODEL_V1.md`. The browser runtime has a companion local visualization panel.


## CRYPTIC portfolio integration

The current cross-repository merge receipt and source/function pathing map are recorded in [docs/CRYPTIC_PORTFOLIO_MERGE_RECEIPT_20261203.md](docs/CRYPTIC_PORTFOLIO_MERGE_RECEIPT_20261203.md) and [portfolio/CRYPTIC_PORTFOLIO_STAGE_V1_1.json](portfolio/CRYPTIC_PORTFOLIO_STAGE_V1_1.json). The registry distinguishes merged contracts from open changes awaiting validation; it does not imply all adapters or workers are active.


## Portfolio status update

See [CRYPTIC Portfolio Stage v1.2](portfolio/CRYPTIC_PORTFOLIO_STAGE_V1_2.json) and [validation follow-up](docs/CRYPTIC_VALIDATION_UPDATE_20261203.md) for merge SHAs, canonical paths, feature mappings, and the three branches still awaiting verified checks.

## NEXUS NCBRE Integration

NEXUS NCBRE adds a Bitcoin-specific work-verification and provenance boundary. This is an additive, contract-first integration; it does not imply that a remote NCBRE service or worker is deployed. See the [NCBRE contract](docs/integrations/NCBRE_CONTRACT_V1.md).

## I/O-KOMPRESS and energy-aware scheduling

The additive I/O-KOMPRESS stream receiver, Bun → uv/Python producer, configurable Parquet projection, and measured-telemetry stationary Bellman adapter are documented in [docs/IO_KOMPRESS_BELLMAN_RF_V1.md](docs/IO_KOMPRESS_BELLMAN_RF_V1.md). The implementation remains subject to branch CI, optional PyArrow codec verification, and target-device evidence; no RF hardware actuation or perpetual-power guarantee is claimed.
