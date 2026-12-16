<!--
╔══════════════════════════════════════════════════════════════════════════════╗
║ CRYPTIC NEWS LLC · THE NEXUS GENERATION                                     ║
║ AI STUDIO — PROJECT INTEGRATION GUIDE                                        ║
╚══════════════════════════════════════════════════════════════════════════════╝

Copyright © 2026 Cryptic News LLC. All rights reserved.
Third-party software, models, services, names, marks, and source materials
remain the property of their respective owners and are subject to their
applicable licenses and terms.

Artifact ID: CRYPTIC-AI-STUDIO-PROJECT-INTEGRATION-001
Version: 1.0.0
Prepared: 2026-12-16
Canonical repository: https://github.com/Azazeleous/CRYPTIC
Related exact-math handoff: /AI_STUDIO_DRAGONIOS_HANDOFF.md
Status: integration specification; provider connection and deployment are
        not claimed by the existence of this document.
-->

# CRYPTIC — AI STUDIO PROJECT INTEGRATION GUIDE

## 0. Instruction to the receiving AI Studio project

You are being given the CRYPTIC repository as an existing software architecture
and implementation—not as a blank-slate application and not as permission to
rewrite it wholesale.

Your task is to understand the repository, preserve its existing contracts,
and propose or implement a controlled integration between Google AI Studio /
Gemini and CRYPTIC.

Treat the GitHub repository as the source of truth for current code and
committed project documentation:

https://github.com/Azazeleous/CRYPTIC

Before changing code:

1. Inspect the repository README, architecture, API, capability ledger,
   security model, verification policy, model-adapter conventions, and current
   tests.
2. Inspect the current default branch and record the exact commit SHA used.
3. Map every proposed integration change to existing files and interfaces.
4. Identify what is implemented, tested, integrated, and production-verified.
5. Do not infer implementation from a directory name, design document, or
   proposed capability.
6. Do not replace existing modules with a new architecture simply because a
   generated scaffold is easier.
7. Produce a plan and file-level change list before making broad changes.
8. Preserve backward compatibility unless a versioned migration is explicitly
   approved.
9. Never place credentials, private keys, tokens, seed phrases, or personal
   conversation data in source code, prompts, logs, test fixtures, or commits.
10. Run relevant tests and report actual command output and commit references.
    Never fabricate test results, execution receipts, provider access, or
    production status.

If repository access is unavailable in your AI Studio environment, ask for the
repository files or an authorized GitHub connection. Do not pretend to have
read files that were not supplied.

## 1. Project identity and purpose

**CRYPTIC** is a source-grounded, extensible model and runtime. Its repository
is the canonical architecture, implementation, evidence, and operational
record for this project.

The system is designed to ingest information from controlled sources, retain
provenance, normalize observations, verify identity and integrity, route model
tasks, manage extensions through explicit capability boundaries, and preserve
reproducible operational evidence.

The integration must strengthen this system without making CRYPTIC dependent
on a single model vendor.

Primary repository:
- https://github.com/Azazeleous/CRYPTIC

Primary integration target:
- Google AI Studio / Gemini model API, behind a provider adapter.

Related system identities:
- **NEXUS** — coordination, workflow routing, and service interoperability.
- **GAIA** — the broader unified architecture and shared system coordination.
- **ADAM** — evidence-based verification and gated state transitions.
- **ANIMA** — historical continuity and preservation of prior states.
- **CRYPTIC** — computational, cryptographic, ingestion, model, and evidence
  implementation.
- **Dragonios Forensics** — designated downstream consumer for forensic
  evidence envelopes where separately configured and authorized.

These names describe architectural responsibilities. They do not establish
that every named service is deployed, reachable, or connected.

## 2. Existing repository architecture

The current repository is organized around these responsibilities:

| Path | Responsibility |
|---|---|
| `docs/` | Architecture, requirements, decisions, security, API, operations, research |
| `src/` | Core runtime, ingestion, normalization, verification, reasoning, learning |
| `adapters/` | Source-specific connectors, including model and protocol adapters |
| `models/` | Provider-independent interfaces, inference, training, evaluation, registry |
| `extensions/` | Extension manifests, adapters, sandboxing, and tests |
| `storage/` | Content-addressed objects, manifests, indexes, backends, recovery |
| `error-correction/` | Finite-field, Reed–Solomon, QC-LDPC, and re-verification components |
| `mining/` | Four-lane SHA-256 reference miner, framing, and scheduling |
| `cryptography/pq/` | Post-quantum suite selection and provider boundary |
| `device/` | Device enrollment, assistant, discovery, and bridges |
| `sos/` | Capability-scoped virtual computer and process records |
| `web/` | Operator application and visual computer |
| `tests/` | Unit, integration, conformance, security, recovery, and property tests |
| `ops/` | Deployment, observability, backup, restore, and maintenance |
| `configs/` | Validated example configuration; never production secrets |

Core architecture layers:

1. Source layer.
2. Source-specific adapter layer.
3. Bounded ingestion layer.
4. Canonical data layer.
5. Verification layer.
6. Provider-independent model layer.
7. Extension and capability layer.
8. Storage layer.
9. Device and supervised-operations layer.
10. Operator/API layer.

The control plane owns configuration, enrollment, capability grants, policies,
registries, and audit events. The data plane carries bounded observations and
computation payloads. Data-plane messages must not silently modify control
plane policy.

## 3. Current project status — baseline, not an expansion of claims

The repository README, capability ledger, roadmap, and verification policy
are authoritative for the implementation status at the inspected commit.
The following summary is a guide for integration planning, not a substitute
for re-reading those files at the current HEAD.

### Existing implementation and test evidence recorded in the repository

- Source registry and adapter interface.
- Bounded JSON-RPC transport and EVM/Solana identity foundations.
- Raw observation journal with canonical JSONL, SHA-256 chaining, locking,
  fsync, and tamper detection.
- Chain normalization, discrepancy reporting, and deterministic offline
  journal replay.
- Bounded ingestion coordinator foundations, with DNS deadline isolation and
  some adapter eligibility explicitly still restricted.
- Canonical asset identity and collision-safe alias registry.
- GF(256), Reed–Solomon reference profile, Berlekamp–Welch, QC-LDPC, and
  multi-lane correction components.
- Content-addressed chunk storage and integrity manifests, with physical
  power-loss durability still unverified.
- Signed declarative extension manifests and scoped capability grants.
- SOS virtual filesystem and fixed command interpreter; no arbitrary
  extension-code execution or hard OS isolation claim.
- Device enrollment and mutual-authentication reference implementation;
  live device adapters, platform keystore integration, and hardware
  attestation remain open.
- Supervised whole-request transport and cryptographic binding work.
- GCF/1 consensus reference components, HCCGN-WORK/1 proof verification, and
  ADAM/APEX finality components, with external trust and production gates
  remaining explicit.

### Important open boundaries

- Provider-specific market and model integrations must be verified separately.
- Model routing and local inference are not to be marked implemented merely
  because model directories or interfaces exist.
- A selected post-quantum algorithm is not equivalent to a vetted,
  interoperable, production key-management provider.
- A signed policy does not by itself establish that the policy is correct.
- A repository implementation does not prove a live external service.
- A passing unit test does not establish production deployment.
- The SOS virtual computer is not a claim of host-level isolation.
- Mining reference code is not a claim of a coin-specific consensus adapter
  or a production mining pool client.
- External trust roots, anti-rollback anchors, live validators, key custody,
  durability, and operational security gates remain fail-closed until
  independently evidenced.

AI Studio must preserve these distinctions in every report and generated
artifact.

## 4. Desired role of Google AI Studio / Gemini

Gemini should be introduced as an optional, replaceable model provider.

Expected responsibilities:

- Natural-language interpretation of user-authorized tasks.
- Structured summarization of approved CRYPTIC observations and documents.
- Retrieval-assisted question answering with source references.
- Classification and extraction into versioned schemas.
- Drafting proposed plans, code changes, test cases, and remediation options.
- Tool selection only through explicitly registered CRYPTIC capabilities.
- Analysis of bounded telemetry and evidence records.
- Human-review support for operational and governance decisions.

Gemini must not become the authority for:

- cryptographic verification;
- source identity or chain identity;
- signature validation;
- authorization or capability grants;
- consensus finality;
- proof-of-work acceptance;
- ledger integrity;
- trusted timestamps;
- ADAM promotion decisions;
- production status.

Those functions remain in their designated deterministic and independently
verifiable CRYPTIC components.

## 5. Required model-provider adapter

Implement Gemini behind the existing provider-independent model interface.
First inspect `models/interfaces/README.md`, `models/inference/README.md`,
`models/README.md`, and `adapters/models/README.md`. Follow the actual
contracts found there; do not invent a parallel interface.

Proposed adapter identity:

- Provider: `google`
- Adapter ID: `cryptic.adapters.models.google_gemini`
- Provider family: Gemini API
- Configuration profile: `google_gemini`
- Status until tests and receipts exist: `proposed` or `implemented`, as
  supported by evidence.

Adapter responsibilities:

1. Provider authentication using a secret supplied at runtime.
2. Explicit model identifier and API version configuration.
3. Request/response schema validation.
4. Bounded request size, output size, and timeout.
5. Retry policy limited to safe retryable failures.
6. Rate-limit handling and backpressure.
7. Streaming support only if the shared model interface supports it.
8. Provider error normalization without discarding diagnostic provenance.
9. Usage and latency accounting where returned by the provider.
10. Structured output validation before data enters CRYPTIC.
11. Request and response digest generation where appropriate.
12. Explicit provider/model version metadata in each result.
13. Redaction of credentials and sensitive payload fields from logs.
14. Deterministic test doubles only inside tests, never represented as live
    provider execution.

Do not hard-code a specific Gemini model name as a permanent architecture
constant. Model identifiers, supported capabilities, context limits, and API
versions must be configurable and recorded with each invocation.

## 6. Provider-neutral request and response contract

The shared model request should preserve, at minimum:

- `request_id`
- `correlation_id`
- `task_type`
- `provider_preference` (optional)
- `model_id`
- `system_instruction` (policy-controlled)
- `input` (bounded and classified)
- `response_schema` (versioned, optional)
- `max_output_tokens` or equivalent provider-neutral output bound
- `deadline_ms` or absolute deadline representation
- `safety_policy_id`
- `source_references`
- `created_at`

The normalized response should preserve:

- `request_id`
- `provider_id`
- `model_id`
- `provider_api_version`
- `provider_response_id`, when supplied
- `response_text` or structured response
- `finish_reason`, when supplied
- `usage`, when supplied
- `latency_ms`
- `input_digest`
- `output_digest`
- `source_references`
- `validation_status`
- `error_code` and safe diagnostic details, if applicable
- `observed_at`

Do not invent provider response IDs, usage values, timestamps, or execution
receipts. Distinguish provider-returned values from CRYPTIC-computed metadata.

## 7. Tool and action boundary

Model output is untrusted input. Gemini may propose a tool call, but it cannot
grant itself permission to execute that tool.

Required sequence:

1. Gemini proposes a typed action against a registered capability.
2. CRYPTIC validates the schema and capability identifier.
3. CRYPTIC checks the authenticated principal, scoped grant, policy, and
   resource scope.
4. Risk-sensitive actions require explicit operator approval.
5. A local executor performs only the allowlisted operation.
6. The executor independently validates the result.
7. CRYPTIC records an append-only audit/provenance event.
8. The model receives only the result fields authorized for disclosure.

No arbitrary shell, filesystem, network, BLE, device, wallet, mining, or
administrative action may be executed because a model generated text that
requests it.

For initial integration, default to read-only capabilities. Do not enable
write actions until the corresponding authorization, audit, rollback, and
verification contracts have been reviewed and tested.

## 8. Data, privacy, and provenance requirements

- Send only the minimum task data required by the selected model.
- Classify data before provider transmission.
- Do not transmit secrets, private keys, seed phrases, authentication tokens,
  or unrelated personal information.
- Keep provider credentials outside Git and outside prompts.
- Do not use raw private conversation history as model context by default.
- Record the source, retrieval time, schema version, digest, and verification
  state for ingested observations.
- Preserve original source material where retention is authorized.
- Treat model-generated summaries as derived artifacts, not source evidence.
- Attach citations or source identifiers to claims derived from repository
  files or external observations.
- Apply retention and deletion policies to provider-bound data.
- Ensure operator-visible logs redact credentials and sensitive content.

Use the provider's currently documented data controls and terms during
deployment review. Do not make unsupported claims about retention, training,
or privacy settings.

## 9. AI Studio project setup and handoff procedure

The receiving project should follow this sequence:

### Stage A — Repository baseline

- Open the CRYPTIC repository.
- Record the default branch and exact commit SHA.
- Read the root README and the documents listed in Section 12.
- Inventory the actual model interfaces and adapter implementations.
- Report files inspected and files not accessible.

### Stage B — Integration design

- Map Gemini capabilities to the existing shared model interface.
- Propose the smallest adapter implementation that fits existing conventions.
- Define configuration, secret handling, request bounds, timeout, retry,
  rate-limit, logging, and error contracts.
- Define provider-neutral tests and provider integration tests separately.
- Identify any new dependencies and their licenses.
- Present the file-level change plan before editing.

### Stage C — Implementation

- Add the adapter without rewriting unrelated CRYPTIC subsystems.
- Add configuration examples containing placeholders only.
- Add unit tests for schema validation, normalization, redaction, bounds,
  timeout handling, retries, and failure behavior.
- Add integration tests against the real provider only when credentials and
  explicit authorization are available.
- Keep tests deterministic and label provider-free tests accurately.
- Update model registry and documentation only where the existing design
  requires it.

### Stage D — Verification

- Run formatting, static checks, type checks, and relevant tests.
- Record exact commands, environment, commit SHA, and test counts.
- Run a provider integration test only when an authorized credential exists.
- Capture the real provider response metadata without exposing secrets.
- Verify failure paths: invalid key, quota/rate limit, timeout, malformed
  response, schema mismatch, and provider unavailability.
- Do not label the adapter production-ready until security and operational
  gates are complete.

### Stage E — NEXUS and Dragonios handoff

- NEXUS may route model requests through the registered adapter once enabled.
- Return normalized model results and provenance metadata to CRYPTIC.
- Submit forensic evidence to Dragonios only through its explicitly configured
  and authorized intake interface.
- Preserve the original input, normalized output, digests, and receipts as
  separate linked records.
- Dragonios acknowledgement is required before claiming forensic intake.
- ADAM evaluates evidence for any state promotion.
- ANIMA preserves the complete revision and receipt history.

## 10. Required integration deliverables

AI Studio should produce these deliverables in order:

1. **Repository assessment** — exact commit, inspected paths, existing
   interfaces, current capabilities, and unresolved gates.
2. **Integration map** — data flow, trust boundaries, provider boundary, and
   tool authorization path.
3. **Adapter design** — request/response schema, configuration, errors,
   deadlines, retry policy, and logging.
4. **Security review** — secrets, privacy, least privilege, prompt injection,
   untrusted model output, and action controls.
5. **Implementation plan** — exact files to add/change and rationale.
6. **Implementation** — smallest compatible adapter and tests.
7. **Verification report** — exact commands, actual results, commit SHA, and
   known limitations.
8. **Operational runbook** — configuration, startup, health checks, failure
   response, credential rotation, and rollback.
9. **NEXUS routing contract** — registration and event/result envelope.
10. **Dragonios evidence package** — provenance envelope and intake receipt,
    when the receiver is available.

Do not collapse these deliverables into a claim that “the integration is
complete.” Report each stage independently.

## 11. Exact mathematical reference — Grover workstream

A separate root-level handoff records the exact four-qubit Grover
amplitude-amplification result:

`AI_STUDIO_DRAGONIOS_HANDOFF.md`

For a 16-state search space, one marked state `0101`, and three Grover
iterations:

\\[
P_{target} = \sin^2\left(7\arcsin\left(\frac14\right)\right)
= \frac{63001}{65536}
= 0.9613189697265625
\\]

The exact complement is:

\\[
P_{unmarked,total} = \frac{2535}{65536}
= 0.0386810302734375
\\]

Each of the fifteen unmarked states has probability:

\\[
P_{each\ unmarked} = \frac{169}{65536}
= 0.0025787353515625
\\]

The displayed target percentage is 96.131897% (rounded to six decimal
places). Preserve exact fractions in machine-readable records.

This is a mathematical reference. It is not a claim that Gemini, AI Studio,
a simulator, or a physical quantum processor executed the workload. Any
provider or hardware run must have its own genuine execution receipt and
observed output record. Do not mix expected values with observed measurements.

## 12. Required repository reading list

At minimum, inspect these files at the current repository HEAD:

- `README.md`
- `docs/ARCHITECTURE.md`
- `docs/API.md`
- `docs/CAPABILITY_LEDGER.md`
- `docs/ROADMAP.md`
- `docs/SECURITY.md`
- `docs/VERIFICATION.md`
- `docs/CRYPTIC_HYBRID_PROVENANCE.md`
- `docs/GAIA_NEXUS_INTEROPERABILITY_FABRIC_1_1.md`
- `adapters/README.md`
- `adapters/models/README.md`
- `models/README.md`
- `models/interfaces/README.md`
- `models/inference/README.md`
- `AI_STUDIO_DRAGONIOS_HANDOFF.md`

The README, capability ledger, roadmap, and verification policy may change.
Always use their current committed contents rather than copying this summary
as if it were a live status feed.

## 13. Acceptance criteria

The first integration milestone is accepted only when:

- [ ] The adapter conforms to the existing provider-independent model
      interface.
- [ ] Provider identity, model ID, API version, and configuration are explicit.
- [ ] Secrets are supplied securely and absent from source and logs.
- [ ] Input/output bounds and deadlines are enforced.
- [ ] Provider errors and rate limits are normalized safely.
- [ ] Model output is validated before entering CRYPTIC.
- [ ] Model-generated actions cannot bypass capability authorization.
- [ ] Unit tests cover success and failure paths without pretending to contact
      the provider.
- [ ] Authorized provider integration tests have real receipts, if executed.
- [ ] Provenance and audit metadata are recorded.
- [ ] Documentation and capability ledger reflect the evidence actually
      obtained.
- [ ] No unrelated subsystem or existing contract was silently rewritten.

Production acceptance additionally requires security review, operational
monitoring, credential lifecycle, rollback, provider terms review, and
deployment evidence.

## 14. Required response format from AI Studio

Return the assessment in this order:

1. Repository commit SHA and date inspected.
2. Existing model interface and relevant adapter paths discovered.
3. Current implementation status, with evidence and limitations.
4. Proposed Gemini adapter architecture and data flow.
5. Security and privacy boundary.
6. Exact files to create or modify.
7. Test plan and verification commands.
8. Open dependencies, credentials, and external approvals.
9. Risks and rollback plan.
10. Explicit status: `PROPOSED`, `IMPLEMENTED`, `TESTED`,
    `INTEGRATED`, or `PRODUCTION_VERIFIED`, each supported by evidence.

Do not skip directly to code generation if the existing interface or security
boundary has not been inspected.

## 15. Copyright, attribution, and integrity footer

Copyright © 2026 Cryptic News LLC. All rights reserved.

Project attribution: CRYPTIC · The Nexus Generation · GAIA / NEXUS / ADAM /
ANIMA. This document is an integration specification for the CRYPTIC project.

Google, Google AI Studio, Gemini, GitHub, and all other third-party names,
products, services, models, and marks belong to their respective owners.
Their mention identifies intended compatibility or integration targets and
does not imply ownership, endorsement, partnership, or a completed connection.

Integrity record:
- Artifact ID: `CRYPTIC-AI-STUDIO-PROJECT-INTEGRATION-001`
- Version: `1.0.0`
- Canonical path: `docs/integrations/AI_STUDIO_PROJECT_INTEGRATION_GUIDE_V1.md`
- Commit SHA: supplied by GitHub after commit.
- Content digest: compute from committed file bytes when needed.
- Provider connection receipt: pending.
- Dragonios intake receipt: pending.

END OF DOCUMENT
