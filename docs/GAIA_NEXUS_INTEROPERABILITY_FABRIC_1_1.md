# GAIA / NEXUS Interoperability Fabric
## Universal workflow contract — 1.1.0

**Purpose:** Connect independently operable repositories and services through explicit adapters, versioned events, durable receipts, and retryable workflow stages.

**Operating principle:** mutual enhancement without mutual captivity.

### 1. Pipeline

DISCOVER → IDENTIFY → NEGOTIATE → TRANSLATE → EXCHANGE → OBSERVE → ACKNOWLEDGE → RECORD → REPLAY

Every stage is independently observable. A missing optional peer never prevents local startup or local work. Failed exchanges remain retryable and idempotent.

### 2. Canonical envelope

Every interchange event contains:
- `protocol`: `gaia.mesh/1.1`
- `event_id`: stable UUID
- `event_type`: namespaced event type
- `source`: repository/module/device identity
- `destination`: explicit peer or broadcast group
- `correlation_id`: end-to-end workflow correlation
- `causation_id`: preceding event when applicable
- `observed_at`: UTC ISO-8601 timestamp
- `sequence`: monotonic per-source sequence, not a wall-clock substitute
- `beat`: optional pulse index
- `schema_version`: versioned payload schema
- `content_type`: media type
- `payload`: typed value with original representation retained
- `integrity`: SHA-256 digest of canonical envelope body
- `fingerprint`: optional FNV-1a-32 diagnostic only

FNV-1a is never authentication. Use authenticated TLS transport and, where application-level origin authentication is needed, HMAC-SHA256 or asymmetric signatures with managed keys. Do not include secrets in event payloads.

### 3. Base value representation

Values are represented as:
- `kind`: null | boolean | integer | decimal | string | bytes | array | object | quantity | coordinate | timestamp
- `value`: normalized value
- `original`: original lexical/input form, retained when supplied
- `unit`: explicit unit for quantities
- `frame`: explicit reference frame for coordinates
- `precision`: declared precision where applicable
- `locale`: optional language/locale metadata

No silent unit conversion, coordinate-frame substitution, precision loss, byte-order swap, or semantic reinterpretation. Transformations are named, versioned, and reversible where mathematically possible. A one-way hash is never described as reversible.

### 4. Coordinate conventions

- Time interchange: RFC 3339 / ISO-8601 UTC.
- Elapsed duration and pulse scheduling: monotonic clock.
- Spatial coordinates: named CRS, axis order, units, datum, altitude reference, and epoch where relevant.
- Screen coordinates: explicit viewport, origin, pixel ratio, and coordinate space.
- Transformations retain source coordinates and record destination coordinates plus transform identifier/version.
- Unknown coordinate metadata remains unknown; do not guess.

### 5. Alias and phrase resolution

Human phrases and legacy keywords map to documented capability identifiers, not hidden executable instructions. The resolver:
1. preserves the original phrase byte-for-byte;
2. normalizes only a lookup copy;
3. maps known aliases to one or more capability IDs;
4. returns `UNRESOLVED` for unknown phrases;
5. stores candidate interpretations as metadata, never silently executes them.

Aliases can be added without changing the wire protocol. No spelling correction is applied to identifiers such as RAVENEYTE, RAVEN/EYTE, ATPOINT, PLUTO, NextBenchUp, HCCGN, or Apeximal Piscapal.

### 6. Interoperability and autonomy

- Adapters are optional and replaceable.
- Each project owns its storage and lifecycle.
- No shared database is mandatory.
- No remote repository is granted write access by an event.
- Receivers default to receipt-only; actions require explicit receiver-side configuration.
- Retries use event_id idempotency and bounded exponential backoff with jitter.
- Dead-letter records preserve failed events and error context without secrets.
- Local operation continues when peers are offline.
- No implicit permanent device authorization. Pairing uses explicit identity, scoped credentials, revocation, and rotation.

### 7. Workflow delivery

The sender publishes only to an explicit allowlist. Each target is attempted independently. A dispatch acceptance is not a processing receipt. A receiver artifact proves receipt validation only, not production deployment or service health.

Secret name: `NEXUS_MESH_TOKEN`. Configure it as a GitHub Actions secret in the sender repository with minimum repository-dispatch scope for the exact receiver repositories. Never paste its value into source, chat, or workflow artifacts.

### 8. Subsystems and capability registry

The following names are preserved as aliases/identities; implementations must register their actual endpoint and capability declarations before runtime use:

- GAIA: system coordination and shared rendering contracts
- NEXUS: workflow orchestration and service discovery
- ADAM: evidence, provenance, and state-transition accounting (not a mandatory admission gate for ordinary data exchange)
- ANIMA: historical continuity and event lineage
- CRYPTIC: cryptographic and computational services
- MINERVA: reversible transformation and reconstruction where supported
- AXS: polyglot parsing and translation
- HCCGN: computational geometry / graph / convergence capability namespace
- RAVENEYTE / RAVEN/EYTE: telemetry and event transport adapter
- ATPOINT: timestamped observation and event anchoring
- PLUTO: live spatial and planetary visualization
- NextBenchUp: pulse-grid scheduling and adaptive rendering
- OpenWRT: gateway discovery/registry adapter
- NCBRE: mining-work accounting and independently verifiable work receipts
- ORCHBENCH: orchestration and test execution
- ARCHBENCHSHOP: evidence-backed release/promotion workspace

Names alone do not assert that a service is deployed. A capability becomes `available` only when its adapter reports a live endpoint and current health evidence.

### 9. Status model

`declared` → `configured` → `reachable` → `exchanging` → `observed`

Additional states: `degraded`, `offline`, `unresolved`, `revoked`, `unsupported`.

Never upgrade status based solely on a repository file existing.

### 10. Compatibility and evolution

- Semantic versioning for contracts.
- Unknown fields are preserved by compatible relays.
- Unsupported major versions are quarantined, not rewritten.
- Schema migration is explicit and retains the source payload.
- Every adapter declares supported protocol ranges.
- No project-wide rewrite is implied by adding this contract.
