# OSMOSIS Protocol v1

Release: 0.1.0-beta.1  
Status: integration branch; observation-only; not production verified.

## Purpose

OSMOSIS connects CRYPTIC's bounded discovery and forensic provenance model with
The-Mint's universal mining, MemoryFabric, mint-proof, and operator UI. It also
defines a source-to-insight-card contract for material imported from the Nexus
Forensic Lineage / IRDatabase ERD Google AI Studio project.

## Preservation and authority

- Source repositories remain authoritative and unchanged on their default branches.
- Integration work is additive on osmosis/beta-0.1.0.
- Every card records source path, repository/ref when supplied, retrieval time,
  SHA-256 content digest, and observed status.
- Commonality links are candidate relationships based on identical explicit
  symbols, schema identifiers, or API route strings.
- Snippets are display/export material only; execution is disabled.
- Secret material is rejected. No private keys, seed phrases, credentials, or
  raw tokens are accepted into an ingestion bundle.
- No Coinbase charge, payment, transfer, mint settlement, or wallet operation
  is invoked by OSMOSIS.
- Promotion requires independent source verification, tests, security review,
  and an append-only release receipt.

## Connected architecture

1. Forensic Lineage / IRDatabase ERD: available page context confirms Firestore
   owner-scoped access rules, README-first memory, and chained AICard workflows.
   Full source export was not available through the current browser read surface.
2. CRYPTIC: canonical Python runtime, finite-window SHA-256 reference miner,
   bounded read-only universal discovery engine, provenance index, and tests.
3. The-Mint: React/TypeScript operator surface, TypeScript universal discovery
   engine, MemoryFabric Merkle construction, Sentinel claim audit, and separate
   Coinbase payment-rail implementation.
4. OSMOSIS: normalizes imported source files into evidence-linked cards and
   explicit commonality edges without replacing source engines.

## Card contract

Each cryptic.osmosis.insight-card.v1 card contains an immutable card ID,
evidence metadata, SHA-256 digest, source language, detected symbols, schema
references, API routes, bounded snippet preview, static review findings, and
explicit observed / not-verified / execution-disabled states.

The cryptic.osmosis.bundle.v1 digest detects changes to canonical bundle data.
It is not a digital signature and does not authenticate an issuer.

## Research captured from open tabs

- Digi's 16-bit Transmit Request frame 0x01 is explicitly deprecated for legacy
  compatibility. New API-mode designs should use frame 0x10; frame IDs correlate
  responses. This is a protocol-design note, not a transmission instruction.
- LLVM's Magic.cpp is a file-format identification implementation. Forensic
  ingestion should prefer content/magic-byte identification over trusting file
  extensions alone. This release records the reference and does not copy LLVM
  implementation code.
- The SO(2) / exponential-map search tab is retained as an unverified research
  lead for visualization/rotation metadata, not as a security primitive.
- Search-result snippets such as FRAME_MAGIC = 0x1 remain unverified until tied
  to a primary source and exact revision.

## Known limitations

- The two CRYPTICS MINT / CRYPTIC AI Studio tabs could not be read by the
  connected browser extension because host access was not granted. Their
  matching GitHub repositories were inspected instead.
- The Forensic Lineage AI Studio page context is available, but its full source
  tree was not exported. Import the app source archive for file-level comparison.
- The UI ingestion surface is local-file based and does not silently fetch
  private GitHub or Google resources.
- Python and TypeScript adapters share a schema contract but still require
  cross-language conformance tests before production promotion.
