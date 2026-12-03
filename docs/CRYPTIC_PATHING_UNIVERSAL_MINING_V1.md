# CRYPTIC Pathing & Feature Integration — Universal Mining

**Canonical implementation:** `src/mining/universal.py`  
**Source:** https://github.com/Azazeleous/CRYPTIC/blob/enhancement/universal-mining-v1-20261203/src/mining/universal.py  
**Contract:** `cryptic.universal-mining.v1`

| Feature | Function / symbol | Path | Integration |
|---|---|---|---|
| Domain registry | `DOMAINS` | `src/mining/universal.py` | Declares knowledge, repository, data, digital_asset, computational, infrastructure |
| Adapter declaration | `MiningSource.validate()` | same | Enforces source ID, supported domain, callable adapter, read-only mode |
| Source registration | `UniversalMiningEngine.register_source()` | same | Adds explicitly granted adapter |
| Discovery execution | `UniversalMiningEngine.run()` | same | Runs bounded adapter and returns a DiscoveryBatch |
| Receipt serialization | `DiscoveryRecord.to_dict()`, `DiscoveryBatch.to_dict()` | same | Produces versioned receipt payloads |
| Correlation | `correlate_records()` | same | Derives relations without deleting duplicate observations |
| Package API | `src/mining/__init__.py` | same package | Re-exports universal mining types and helpers |

## Consumer pathing

- Browser operator: https://github.com/machackabook/Cryptic/blob/enhancement/universal-mining-dashboard-v1-20261203/modules/mining.js — local adapter/bridge discovery request.
- Admission: https://github.com/machackabook/Project-NexusCryptic/blob/enhancement/universal-mining-adam-v1-20261203/ADAM_CORE/UNIVERSAL_MINING_INTEGRATION.md — Observe → Propose → Validate → Promote.
- Receipt contract: https://github.com/machackabook/NEXUS-SENTINEL-LEDGER/blob/enhancement/universal-mining-receipts-v1-20261203/schemas/cryptic.universal-mining-receipt.v1.schema.json — schema only; writer remains separate.
- Factory: https://github.com/machackabook/Gaia-The-Nexus-Generation/blob/enhancement/cryptic-universal-mining-factory-v1-20261203/factory/cryptic-universal-mining-v1.json — bounded job lifecycle contract.

## Runtime boundary

This module is a discovery coordinator, not a consensus proof-of-work miner, wallet signer, network scanner, or ledger writer. Adapters are inert until explicitly registered. Persistence occurs only through an injected receipt sink.