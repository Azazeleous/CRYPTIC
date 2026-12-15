# CRYPTIC Computation Procedures & Policy — Universal Pipeline v1.1

## Authority and scope

CCPP is the common data-handling and computation policy boundary for
CRYPTIC, GAIA, NEXUS, ADAM, GOD, Sentinel, SOS, Atlas, and mining services.
It is a policy and provenance layer, not a new cryptographic primitive or a
replacement for established consensus algorithms.

Every participating subsystem must use a versioned CCPP adapter. Legacy
paths remain explicitly identified until their adapters are migrated; they
must not be described as universally governed merely because the policy
package exists.

## Canonical lifecycle

`DISCOVER → IDENTIFY → CLASSIFY → AUTHORIZE → BOUND → SEGMENT → ENCRYPT
→ VERIFY → RECEIPT → ADMIT → CONSUME → AUDIT`

- Discover only explicitly configured sources.
- Bind every source to a stable source ID, schema, owner, and acquisition method.
- Classify data as public, internal, confidential, or restricted.
- Require purpose, consent, and authorization before protected processing.
- Apply byte, page, worker, time, and retention bounds.
- Encrypt data using maintained AEAD implementations; do not invent ciphers.
- Verify segment authentication and reconstruction before admission.
- Persist ciphertext and a provenance receipt; do not persist plaintext in the
  CCPP vault.
- Fail closed on missing evidence, invalid receipts, or policy errors.

## Inverse-operation admission

`ADMIT(F^-1) = B AND P AND D AND V`

B = bijectivity proven over the declared domain.
P = all parameters and keys preserved.
D = operation ordering and dependencies preserved.
V = independent round-trip verification.

Unknown evidence is HOLD. Conditional inverses requiring saved side
information must declare that information and its custody explicitly.

## Data and computation planes

1. **Data plane:** encrypted objects, metadata, source identity, schema, and
   retention labels.
2. **Evidence plane:** append-only receipts, hash-chain checkpoints, signatures,
   independent verification results, and policy decisions.
3. **Control plane:** capability-scoped actions, source grants, key references,
   retention/deletion policy, and operator approvals.

Never store keys, bearer tokens, OAuth credentials, raw secrets, or plaintext
restricted content in receipts, logs, Git history, or telemetry.

## Integration contract

- **CRYPTIC ingestion:** use `CCPPIngestionGateway` from the bounded ingestion
  runtime's CCPP mode. The CCPP mode writes authenticated ciphertext envelopes
  and receipt records instead of the legacy plaintext observation journal.
- **Mining:** require explicit source/purpose/consent/authorization, bounded
  attempts and worker counts, unchanged consensus preimages, independent proof
  verification, and committed policy receipts.
- **Pool:** authenticate worker identity outside caller-controlled payloads;
  preserve active-target verification; record proof commitments and admission
  receipts.
- **GAIA/NEXUS/UNIOMNI:** verify CCPP receipts before indexing or promoting
  objects; preserve source timestamps and conversation IDs as metadata.
- **ADAM:** Observe → Propose → Validate → Promote. `AdamCommitStore` can be
  configured with `require_ccpp=True` and a `CCPPReceiptVerifier`. It accepts
  only a fresh, action-specific `CRYPTIC-CCPP-ADAM-STATE-ADMISSION/1` receipt
  for `adam-state-commit`; Cain/Abel proof roles cannot bypass it.
- **Sentinel:** continuously audit missing receipts, chain breaks, unauthorized
  scopes, stale grants, unencrypted restricted objects, and policy bypasses.
- **SOS:** `VirtualComputer` can be configured with `require_ccpp=True` and a
  `CCPPReceiptVerifier`. Extension installation, capability grants, revocation,
  and commands require fresh `CRYPTIC-CCPP-SOS-OPERATION-ADMISSION/1` receipts
  bound to the exact action and resource. The separate SOS capability grant
  remains mandatory; CCPP does not replace it. No ambient shell, filesystem,
  or device authority is introduced.
- **TDOC:** bind every future document artifact to its CCPP source receipt,
  schema, version, and provenance chain.
- **Orchestrator:** use `CCPPOrchestratorGate` to require an
  `orchestrator.job.schedule` receipt bound to the exact job ID before
  scheduling. This is an adapter contract; no existing scheduler is silently
  claimed to be wired.
- **Memory:** use `CCPPMemoryPromotionGate` before promoting extracted or
  weighted memory into durable state.
- **Atlas:** use `CCPPAtlasIndexGate` before indexing or publishing a record.
- **TDOC:** use `CCPPTDOCArtifactGate` before promoting a document artifact.
- **GOD/GCF:** `GODNetworkAuthorizer` and
  `ValidatorSetProposalAuthorizer` can require a fresh
  `CRYPTIC-CCPP-GOD-AUTHORIZATION/1` receipt bound to the exact canonical GCF
  proposal digest and `gcf-proposal` stage, before the existing GOD/validator
  policy runs. For historical finality-certificate verification, the receipt
  is checked at the proposal's signed `issued_at` time through
  `CCPPReceiptVerifier.verify_at`, not against today's clock. CCPP does not
  replace the host-authoritative GOD gate or GCF quorum/finality checks.
- **GOD stages:** use `CCPPGODStageGate` for other privileged governance
  transitions.
- **Sentinel:** `CCPPSentinel` is a read-only auditor for full-chain integrity,
  protected-event authorization, and referenced encrypted-vault objects.
- **Receipt freshness:** `CCPPReceiptVerifier` validates the entire ledger
  chain and then checks the referenced sequence/hash, ledger identity, and
  short validity window (default maximum age 300 seconds). Downstream gates
  must additionally bind the verified event schema, action, and resource.

## History reconstruction

History import must use user-authorized exports or explicitly connected
sources. Preserve original timestamps and source identifiers, compute content
hashes, deduplicate without discarding provenance, and record gaps/unknown
ordering. Do not claim account-wide completeness until every source is
enumerated and independently reconciled. Do not bypass source permissions,
authentication, or platform export controls.

## Key and ledger security

Use external KMS/OS keystores where available. Keep key references in receipts,
never key material. Rotate keys by version and retain the decryption key
according to retention policy. Protect ledger roots with separately held
signatures or external anchoring; a local hash chain alone is tamper-evident,
not an independent root of trust.

## Promotion gates

`OBSERVED → PROPOSED → VALIDATED → PROMOTED`

Promotion requires source authorization, schema validation, encryption,
receipt verification, independent checks, test evidence, and operator
approval for privileged changes. HOLD is the safe default.

## Non-goals

CCPP does not make SHA-256 reversible, provide generic hash preimages, prove
that an external source is truthful, create consent on behalf of a source
owner, or make custom transformations secure merely by naming them
cryptographic. Novel cryptographic constructions require formal analysis and
independent cryptographic review before production use.


## Current code adapters

The following opt-in adapters are present on this feature branch:

- `src/ingestion/runtime.py`: `run(None, source_ids, ccpp_gateway=gateway)`
  routes pages to encrypted object storage and receipts; passing a legacy
  journal path in CCPP mode is rejected.
- `src/adam/commit_store.py`: ADAM commits can require a verified, fresh,
  action-specific CCPP receipt reference.
- `src/governance/god_adapter.py`: GOD proposal authorization can require a
  fresh receipt bound to the canonical GCF proposal digest while retaining the
  independent host-authoritative GOD and validator-set checks.
- `src/sos/virtual_computer.py`: SOS mutation and command operations can
  require fresh, action/resource-bound CCPP receipt references.
- `src/mining/governed_adapter.py` and `src/mining/pool_service.py`: governed
  miner and pool admission remain opt-in and preserve consensus preimages.

These are feature-branch integrations, not default-enabled production policy.
Migration and enforcement across every subsystem require explicit configuration,
CI evidence, key custody, independent review, and promotion approval.


## Downstream gate adapters

`src/cryptic_policy/gates.py` provides action-specific, fail-closed adapters
for the orchestrator, memory promotion, Atlas indexing, TDOC artifact
promotion, and GOD stage admission. Each gate checks the complete CCPP receipt
chain through its supplied verifier and binds the receipt to one exact action,
purpose, and resource identifier. These adapters are reusable contracts; a
specific scheduler, memory store, Atlas indexer, TDOC publisher, or GOD
controller is only considered integrated after it calls the gate in its own
execution path and supplies a real ledger verifier.
