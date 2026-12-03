# CRYPTIC Universal Mining Engine v1

## Purpose

The Universal Mining Engine coordinates six read-only discovery domains:

1. **Knowledge** — documents, research, equations, algorithms, and evidence.
2. **Repository** — source trees, commits, dependencies, dormant branches, and reusable components.
3. **Data** — structured records, anomalies, patterns, and provenance.
4. **Digital assets** — public wallet/address observations, chain identifiers, transaction references, token metadata, and asset reconciliation.
5. **Computational** — algorithm experiments, optimization runs, multiway branches, and measured results.
6. **Infrastructure** — authorized node inventory, capacity observations, storage, network metadata, and health telemetry.

This layer is an orchestration contract. It does not replace CRYPTIC's existing SHA-256d, four-lane, HCCGN, symplectic, trophy, or receipt-wallet mining implementations.

## Integration

- Module: `src/mining/universal.py`
- Existing proof-of-work orchestration remains in `src/mining/unified_engine.py`.
- Existing canonical asset identity remains in `src/ingestion/asset_identity.py`.
- Existing raw observation journaling remains in `src/ingestion/observation_log.py`.
- Existing trophy and receipt provenance remains in `src/mining/trophy_manifest.py` and `src/mining/provenance_index.py`.

Adapters are registered explicitly through `MiningSource`. A source must be read-only and declare exactly one supported domain. No network source is contacted until the caller registers its adapter. The engine itself has no provider keys, network clients, wallet signer, or transfer capability.

## Execution contract

```text
DISCOVER SOURCE
    -> VALIDATE READ-ONLY GRANT
    -> RUN BOUNDED ADAPTER
    -> NORMALIZE JSON OBSERVATIONS
    -> REJECT SECRET-BEARING RECORDS
    -> HASH ARTIFACT + OBSERVATION
    -> CORRELATE EXACT SHARED FIELDS
    -> APPEND THROUGH INJECTED RECEIPT SINK
    -> REPORT OBSERVED / ERROR / PERSISTENCE STATE
```

The default maximum is 100 observations per domain; callers may select 1–1000. Each payload is limited to 256 KiB and 32 nesting levels. Source exceptions are isolated so one failed adapter does not suppress results from other registered adapters.

## Provenance and preservation

- Every observation has a content-derived `artifact_id` and a run/source/ordinal-derived `observation_id`.
- Exact duplicate artifacts are retained as separate observations. They are not discarded or overwritten.
- Correlation edges contain a hash of the matched value, not the raw value.
- Records are marked `observed`, never `verified` by discovery alone.
- Persistence is reported as successful only when an injected receipt sink accepts every record.
- The engine does not silently overwrite an existing ledger or invent an external trust anchor.

## Digital-asset boundary

The digital-asset domain supports read-only discovery and reconciliation metadata. Public addresses, chain identifiers, transaction hashes, token identifiers, and balances may be represented by registered adapters. Private keys, mnemonic phrases, seed phrases, passwords, API keys, access tokens, credentials, and authorization headers are rejected from payloads. The engine does not unlock wallets, derive secrets, sign transactions, or move assets.

An apparently dormant wallet is only a discovery result. Ownership, legal authority, chain finality, recoverability, and current value require independent evidence and must not be inferred from inactivity.

## Tests

Run the new tests:

```bash
python -m unittest tests.test_universal_mining -v
```

Run the full suite:

```bash
python -m unittest discover -s tests -v
```

## Status

The module supplies a bounded orchestration API and deterministic unit tests. It does not claim that all six adapter families have been connected to live data sources. Each adapter must be added and independently tested in its owning repository before it can be called operational.


Observation payloads retain normalized source evidence, including public identifiers when supplied by the source. Correlation records themselves expose only the digest of a matched value; they do not replace or erase the source payload.
