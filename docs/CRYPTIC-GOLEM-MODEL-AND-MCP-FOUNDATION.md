# CRYPTIC Golem Runtime — Model API, MCP, and Provenance Ingestion

**[SS][TDOC-META-WRAPPER-V13-§-CRYPTIC-GOLEM-RUNTIME]**  
**Status:** Initial implementation scaffold committed to a review branch; local execution and MCP-client conformance still require verification.  
**Canonical owner:** Azazeleous / CRYPTIC  
**Runtime:** Node.js 20+, built-in modules only

## Purpose

Establish CRYPTIC as the independent runtime foundation for the Golem: a model-agnostic agent interface with an OpenAI-compatible chat API, a stateless MCP HTTP endpoint, and provenance-preserving ingestion tools.

The Golem is an agent identity/workflow, not a proprietary model. It can use Ollama locally, another OpenAI-compatible provider, or a future provider adapter without changing the MCP tool contract.

## Responsibility boundaries

- **CRYPTIC:** canonical provider adapters, API/MCP runtime, ingestion, provenance, verification, model and extension contracts.
- **Golem:** agent profile, task planning, repository understanding, and controlled invocation of CRYPTIC tools.
- **Azazeleous/-z-m:** master profile registry, cross-project workflow registration, and device/runtime integration.
- **Sovereign-Operating-System:** desktop/terminal execution surface and future agent-host adapter.

## Runtime topology

```text
Architect / CLI / IDE
        |
        v
Golem compatibility client
        |
        +---- OpenAI-compatible API: /v1/chat/completions
        |              |
        |              v
        |        Provider adapter
        |          |       |
        |        Ollama  OpenAI-compatible endpoint
        |
        +---- MCP Streamable HTTP profile: POST /mcp
                       |
                 CRYPTIC tools
                  |          |
              ingest_text  ingest_file
                  |          |
                  +---- provenance ledger
                             |
                      local JSONL store
```

## Implemented in this branch

- `src/agent-runtime/provider.mjs`: OpenAI-compatible provider adapter; defaults to Ollama at `127.0.0.1:11434/v1` and `llama3.2:1b`.
- `src/agent-runtime/ingestion.mjs`: bounded local repository manifest generation, text and allowlisted source-file ingestion; SHA-256 source digests; chunk records; append-only JSONL observations.\n- `src/agent-runtime/github-ingest.mjs`: read-only GitHub tree manifests and selected-file ingestion, gated by a repository allowlist and a fine-grained read-only token.
- `src/agent-runtime/server.mjs`: local HTTP server exposing `/healthz`, `/v1/models`, `/v1/chat/completions`, and `POST /mcp`.
- `src/agent-runtime/workflow.mjs`: typed capability registry and dependency-graph planner; validates unknown capabilities, missing dependencies, duplicate IDs and cycles. Planning is intentionally non-executing.
- `src/agent-runtime/workflow.test.mjs`: Node test cases for registry, topological order, approval flags, and malformed graphs.
- `src/agent-runtime/github-ingest.test.mjs`: Node test cases for Git's canonical blob-object hash and commit/manifest/path/blob binding.

The MCP endpoint implements a deliberately small stateless JSON-RPC tool profile: `initialize`, `ping`, `tools/list`, and `tools/call`. Its tools include `capability_registry` and `plan_workflow` in addition to `cryptic_status`, `build_repository_manifest`, `github_repository_manifest`, `github_ingest_file` (requires the manifest path, `expected_blob_sha`, `expected_commit_sha`, and `expected_manifest_sha256`), `ingest_file`, and `ingest_text`. `plan_workflow` accepts a bounded typed DAG and returns a dependency-resolved execution order with risk/approval annotations; it does not execute any stage. It does not claim support for MCP resources, prompts, SSE streaming, session resumption, or the complete SDK feature set. Adopt the official MCP SDK when those features become requirements.

## Workflow planner checks

Run the deterministic planner tests with Node.js 20 or newer:

```bash
node --test src/agent-runtime/*.test.mjs
```

The planner is plan-only. A future executor must separately implement adapter isolation, per-stage authorization, timeouts, idempotency, output-schema checks, checkpointing and recovery before any planned action is executable.

## Start locally

From the repository root:

```bash
node --version
# Node.js 20 or newer
CRYPTIC_PROVIDER_BASE_URL=http://127.0.0.1:11434/v1 \
CRYPTIC_MODEL=llama3.2:1b \
node src/agent-runtime/server.mjs
```

Optional environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `CRYPTIC_BIND_HOST` | `127.0.0.1` | Bind address; non-loopback requires a bearer token |
| `CRYPTIC_PORT` | `8765` | Runtime port |
| `CRYPTIC_MCP_TOKEN` | empty | Optional bearer token; mandatory for non-loopback binding |
| `CRYPTIC_PROVIDER_BASE_URL` | `http://127.0.0.1:11434/v1` | Ollama or compatible provider base |
| `CRYPTIC_PROVIDER_API_KEY` | empty | Provider credential, supplied only through environment |
| `CRYPTIC_MODEL` | `llama3.2:1b` | Default model identifier |
| `CRYPTIC_INGEST_ROOT` | current working directory | Root allowed for relative file ingestion |
| `CRYPTIC_INGEST_DIR` | `./var/cryptic-ingest` | Local provenance ledger directory |\n| `CRYPTIC_GITHUB_TOKEN` | empty | Fine-grained GitHub token with Contents: Read-only on selected repositories |\n| `CRYPTIC_GITHUB_ALLOWED_REPOS` | empty | Comma-separated exact `owner/repo` allowlist; empty means GitHub ingestion is disabled |\n| `CRYPTIC_GITHUB_MAX_FILE_BYTES` | `1048576` | Maximum selected GitHub file size |\n| `CRYPTIC_GITHUB_MANIFEST_MAX_FILES` | `2000` | Maximum manifest entries returned |

Do not expose this service directly to the public internet. For remote device access, place it behind an authenticated encrypted overlay and retain application-level authorization. Do not put credentials in Git.

## Smoke checks

```bash
curl -fsS http://127.0.0.1:8765/healthz

curl -fsS http://127.0.0.1:8765/v1/models

curl -fsS http://127.0.0.1:8765/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"llama3.2:1b","messages":[{"role":"user","content":"Reply with CRYPTIC runtime online."}],"stream":false}'

curl -fsS http://127.0.0.1:8765/mcp \
  -X POST -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"cryptic-smoke","version":"0.1.0"}}}'

curl -fsS http://127.0.0.1:8765/mcp \
  -X POST -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
```

## Golem ingestion contract

The Golem should first call `github_repository_manifest` for an explicitly allowlisted GitHub repository (or `build_repository_manifest` for a local checkout). The GitHub tool reads repository tree metadata only and returns a bounded manifest with file paths, sizes, extensions, Git blob identifiers, and a manifest digest. It does not download file contents. The Golem may then request individual selected files through `github_ingest_file`, passing the `git_blob_sha` returned by the manifest. The adapter re-resolves the ref and requires the exact commit SHA and manifest digest from the earlier manifest response. It also verifies that the selected path maps to the supplied blob SHA in that manifest before fetching the immutable Git blob. The blob is checked using Git's canonical NUL-delimited object header, then the SHA-256 content digest is recorded in the shared provenance ledger. A moved branch, substituted path, or substituted blob fails closed. For local checkouts, the local manifest tool skips symlinks and excluded directories. Both paths support selected-source ingestion through `ingest_file` or `ingest_text`.

Each accepted source is represented by:
- source label or repository-relative path;
- retrieval/ingestion timestamp;
- SHA-256 digest of the original text;
- media type and chunk index/count;
- metadata supplied by the caller;
- exact text chunk stored in the local append-only JSONL ledger.

The first version does not automatically crawl or ingest every remote repository. It can inspect an explicitly allowlisted GitHub tree, then ingest only individually selected files. It does not execute ingested code, create embeddings, fine-tune weights, or grant permissions. Repository acquisition, indexing, embedding, training, and tool authorization are separate stages with separate evidence.

## Security and trust boundaries

- Default bind is loopback only.
- Non-loopback binding is refused unless `CRYPTIC_MCP_TOKEN` is set.
- Provider credentials and the GitHub read token are read from environment variables, never source files.\n- GitHub ingestion is disabled unless both `CRYPTIC_GITHUB_TOKEN` and an exact `CRYPTIC_GITHUB_ALLOWED_REPOS` allowlist are configured. Use a fine-grained token with Contents: Read-only only.
- No arbitrary shell, browser, network-fetch, or unrestricted filesystem tool is exposed.
- File ingestion is relative to an explicit root, extension-allowlisted, size-limited, and rejects secret-like names, excluded directories, and symlink escapes.
- Ingestion records are data, not executable instructions. Prompt injection found in source material must remain untrusted input.
- The local JSONL ledger is append-only by application behavior, not tamper-proof storage. A later hardening stage should add signed manifests, hash chaining, external anchoring, retention policy, and independent verification.
- This initial runtime is not yet production-certified. Require tests, MCP client interoperability checks, auth/rate-limit review, and deployment hardening before remote exposure.

## Evolution plan

1. **V1 — Runtime/API/MCP:** local model adapter, tool endpoint, provenance ingestion (this branch).
2. **V2 — Golem repository reader:** bounded GitHub tree manifests and selected-file ingestion are scaffolded here; add revision-pinned resumable checkpoints, `.gitignore` parity, and signed acquisition receipts.
3. **V3 — Knowledge index:** chunk deduplication, embedding adapter, vector/hybrid search, source citations.
4. **V4 — Agent execution:** typed tools, policy scopes, human approval, task ledger, and recovery.
5. **V5 — Multi-node fabric:** Termux and GAIA's Window adapters, authenticated transport, signed sync receipts.
6. **V6 — Model creation:** dataset curation, evaluation harness, reproducible fine-tuning/training jobs, model artifact registry, and provenance-bound releases.

## Acceptance criteria before calling this operational

- Node syntax checks pass for every module.
- Local Ollama request returns a real provider response.
- A compatible MCP client completes initialize, tools/list, and tools/call.
- Path traversal, symlink escape, secret-name, oversized file, and malformed JSON tests pass.
- A restart preserves prior ingestion records.
- No credential appears in the repository or logs.
- Status labels remain evidence-based: documented, implemented, tested, configured, healthy, integrated.

---

**The Architect / Nexus / Cryptic News LLC / Project: The Nexus Generation: GaiaSSoul / SERIES: The Nexus of Gaia / ID: 137451921129154222|040592|433855274**


## Ingestion ledger hardening

The runtime ingestion ledger now uses:
- Unicode code-point chunk boundaries with explicit start/end offsets;
- source and metadata type/size validation, with secret-like metadata keys rejected;
- a per-process serialized append queue;
- a SHA-256 hash chain over canonical JSON records;
- append writes followed by file sync;
- full chain verification before status is reported or an append resumes;
- bounded file, metadata, manifest, and ledger sizes;
- non-symlink ledger checks and symlink-escape rejection for selected files.

This is a local append-only hash-chained ledger, not external WORM storage or a publicly anchored transparency log. The supported runtime model is one writer process per ledger path; multi-process writers require an external lock/transaction service.

## Provider network and payload boundary

The OpenAI-compatible adapter defaults to the local Ollama endpoint at 127.0.0.1. A non-loopback provider is rejected unless all three conditions are met: HTTPS, CRYPTIC_PROVIDER_ALLOW_REMOTE=1, and a configured API key. Provider redirects are disabled so an Authorization header is not forwarded to a redirect target.

Provider calls have bounded timeouts, request/response byte limits, message counts, message sizes, model names, generation parameters, and error-body output. API keys are never included in providerConfig output or error messages. This adapter implements the OpenAI-compatible chat-completions shape; it does not claim native Gemini or Anthropic protocol support.

The remote opt-in is an explicit operator configuration, not an assertion that a remote provider has been connected or tested. A real local Ollama response and a real compatible MCP client initialize/tools/list/tools/call sequence remain acceptance gates.
