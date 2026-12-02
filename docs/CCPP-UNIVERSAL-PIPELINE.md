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
- **ADAM:** Observe → Propose → Validate → Promote. CCPP evidence is a mandatory
  input to Validate; Cain/Abel proof roles cannot bypass it.
- **Sentinel:** continuously audit missing receipts, chain breaks, unauthorized
  scopes, stale grants, unencrypted restricted objects, and policy bypasses.
- **SOS:** expose only capability-scoped read/write operations through CCPP
  adapters; no ambient shell, filesystem, or device authority.
- **TDOC:** bind every future document artifact to its CCPP source receipt,
  schema, version, and provenance chain.
- **Orchestrator:** schedule only admitted jobs, maintain correlation IDs, and
  retain a replayable evidence trail.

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
