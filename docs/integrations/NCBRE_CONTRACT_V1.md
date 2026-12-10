# NEXUS NCBRE Interoperability Contract v1

**Status:** additive integration contract; runtime adapter not yet merged.  
**Canonical CRYPTIC mining source:** `src/mining/universal.py`.

## Purpose

CRYPTIC remains the canonical universal mining coordinator and mining-discovery source. NEXUS NCBRE is the Bitcoin-specific SHA-256d work observation, header verification, bounded nonce-search, and provenance receipt layer.

## Exchange envelope

A future adapter may exchange a versioned `NCBRE_JOB_ENVELOPE_V1` containing:

- stable job and correlation IDs;
- source repository and pinned commit;
- Bitcoin network identity and observed template identity;
- algorithm identifier `SHA256D`;
- serialized 76-byte header prefix and compact target;
- exclusive nonce interval and lane identity;
- optional model-profile receipt reference;
- expiry, cancellation token, and prior checkpoint receipt hash.

The payload must not include RPC credentials, wallet material, API keys, or private endpoints.

## Ownership and proof boundary

- CRYPTIC owns universal mining coordination and its source registry.
- NCBRE owns Bitcoin header parsing, compact target conversion, SHA-256d verification, and Bitcoin-specific RPC boundaries.
- Model profile data is attached as provenance and must never alter Bitcoin consensus fields.
- Discovery records are not proof-of-work solutions.
- A nonce-lane assignment is not a successful hash.
- A candidate header is not a complete block.
- Submission acceptance and canonical-chain inclusion are separate observations.

## Admission

Before an NCBRE job is scheduled, the adapter must validate authorization, capacity, work freshness, disjoint interval, target, network, and provenance. Unknown or stale work is rejected. No automatic wallet operation is permitted.

## Promotion requirements

Pin the CRYPTIC source commit, implement a typed adapter, run contract tests against both repositories, preserve receipt lineage, and record a review receipt. Until then this file is documentation only.
