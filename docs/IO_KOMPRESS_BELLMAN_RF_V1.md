# I/O-KOMPRESS, stationary energy scheduling, and RF telemetry v1

**Module family:** `src.ingestion.io_kompress_pipeline`, `src.mining.energy_harvesting`, `src.mining.parquet_receipts`  
**Runtime path:** Bun producer → `uv` → Python receiver → receipt projection → ADAM admission  
**Status:** additive implementation candidate; repository CI and target-device verification are required before promotion.

## 1. Streaming frame and bounded harvesting

The Bun producer reads a file in 8 MiB chunks, independently applies zlib/DEFLATE compression, and sends the frame to a Python worker started through `uv`. The Python receiver does not decode the payload as text. It preserves arbitrary bytes, including NULs and invalid UTF-8.

Frame v1 is:

| Field | Width | Meaning |
|---|---:|---|
| Magic | 4 bytes | `IKC2` |
| Version | 1 byte | `1` |
| Codec | 1 byte | `1 = zlib-wrapped DEFLATE` |
| Chunk limit | 4 bytes, big-endian | Maximum uncompressed bytes per chunk |
| Chunk record | 40-byte header + payload | Uncompressed length, compressed length, SHA-256, compressed bytes |
| Terminator | 40 bytes | Zero lengths and all-zero digest |
| Footer | 36 bytes | `IKE1` plus whole-stream SHA-256 |

Each chunk is independently decompressed with a declared output bound and checked against its chunk SHA-256. The receiver then checks the whole-stream SHA-256 footer, optional externally supplied expected SHA-256, total output limit, exact chunk lengths, and absence of trailing bytes. The default whole-stream ceiling is 1 GiB and the protocol chunk ceiling is 8 MiB.

The per-chunk and footer digests detect accidental corruption and reordering relative to the frame commitments. They do **not** authenticate the sender: an attacker able to rewrite the frame can rewrite its hashes too. Use the existing signed provenance, enrolled-device, and capability-grant boundaries when crossing an untrusted network. ADAM remains the independent promotion gate.

### Run

From the CRYPTIC repository root:

```bash
bun run scripts/io_kompress_producer.ts ./path/to/input.bin
```

The Bun script starts:

```bash
uv run --no-project python -m src.ingestion.io_kompress_pipeline
```

The worker emits a JSON receipt to stdout and a structured rejection to stderr. The Python `receive_frame(source, sink=...)` API can also stream chunk-verified uncompressed bytes to a caller-provided binary sink. Since the whole-stream footer is checked at EOF, all-or-nothing callers must use a staging sink and promote it only after the function returns successfully. The CLI currently computes and reports the receipt without persisting a copy of the input.

Receipt fields include whole-stream SHA-256, legacy MD5 identifier, per-chunk SHA-256, byte counts, compression ratio, elapsed time, bytes/second, SHA-256 digest-operation count/rate, and a deterministic receipt digest. Timing fields are deliberately excluded from the stable receipt commitment.

## 2. Digest semantics and reversible diagnostics

- SHA-256 output is 64 hexadecimal characters. The pipeline computes the digest over the original uncompressed bytes.
- MD5 output is 32 hexadecimal characters and is retained only as a legacy identifier. It is not accepted as a security or collision-resistance primitive.
- A length/hex-format check classifies a string; it does not prove that the digest corresponds to a particular payload. The frame receiver separately recomputes and checks payload digests.
- The existing `src/ingestion/sha256_inverse.py` contains exact SHA-256 round inversion when the corresponding message-schedule word and round constant are known. It does not invert a final digest without those boundary values.
- A reversible ARX state permutation is not SHA-256, encryption, proof-of-work, or a cryptographic collision search. Swapping two states and XORing their displays is a diagnostic, not a collision proof. PR #47 tracks a separate reversible ARX implementation and its audit boundaries; it remains a draft and is not silently promoted here.

## 3. Parquet / columnar analytics

`src/mining/parquet_receipts.py` writes immutable, rebuildable analytics projections. The append-only receipt ledger remains authoritative; Parquet is not used to validate proofs or determine ADAM acceptance.

Supported compression profiles are `snappy`, `zstd`, `gzip`, `lz4`, and `none`. Dictionary encoding is enabled by default; Parquet uses RLE/bit-packing for dictionary indices and suitable runs. For explicitly selected delta encodings, disable dictionary encoding and provide a column map, for example:

```python
write_receipt_partition(
    rows,
    "var/analytics",
    compression="zstd",
    use_dictionary=False,
    column_encoding={"sequence": "DELTA_BINARY_PACKED"},
)
```

Choose codecs using measured compression ratio, CPU time, storage/network bytes, and energy cost. Do not assume that compression always saves energy: CPU work can exceed the energy avoided by I/O, especially for small or already-compressed payloads.

The resulting Parquet files are readable through PyArrow/Arrow, DuckDB `read_parquet(...)`, or Spark's Parquet reader. These are optional analytics consumers, not new sources of cryptographic authority.

## 4. Stationary Bellman policy and energy harvesting

The existing `EmpiricalBellmanController` solves a stationary, discounted empirical MDP using value iteration:

\[
V(s)=\max_a\left\{\bar r(s,a)+\gamma\sum_{s'}\hat P(s'|s,a)V(s')\right\},\quad 0\leq\gamma<1.
\]

`src/mining/energy_harvesting.py` adds a telemetry adapter over that controller. It discretizes measured battery fraction, queue size, channel quality, harvested input power, RF output power, and output-frequency band into a stable state key. Power quantization is configurable (0.1 W by default). Training transitions must come from observed data; every selectable action must map to a predeclared resource profile. Unknown states and missing action profiles fail closed.

The decision records separate:
- harvested input power \(P_{\mathrm{harvest}}\) in watts;
- measured RF output power \(P_{\mathrm{out}}\) in watts;
- measured output frequency \(f_{\mathrm{out}}\) in hertz;
- battery energy/capacity, queue size, and channel quality.

`P_out` and `f_out` are not conflated. Telemetry is injected by a device-specific provider with source identity and capture time. This module does not access radio hardware or actuate transmit power; its output is an advisory resource profile. Perpetual uptime is a scheduling objective, not a guarantee of perpetual physical energy.

This is a discrete-time stationary discounted MDP. A continuous-time HJB solver, perpetual American-option stopping boundary, and real-options valuation engine are not implemented by this change.

## 5. ADAM gates and verification boundary

The receiver creates integrity evidence; it does not authorize publication, mining submission, or production promotion. Route its receipt through the repository's existing provenance and ADAM/APEX validation contracts. Missing trust roots, unconfigured external authorities, stale telemetry, unsupported codecs, malformed frames, or failed hashes must remain rejected or quarantined.

Unit tests cover binary fidelity, empty payloads, frame truncation, trailing data, digest mismatch, output bounds, digest format, scheduler state matching, and action-profile validation. They are not physical sensor measurements, RF link tests, energy measurements, or proof of target-device performance.
