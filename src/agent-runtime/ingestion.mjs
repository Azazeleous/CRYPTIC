// CRYPTIC Agent Runtime — provenance-preserving local ingestion.
// Records source observations; it does NOT train or fine-tune a model.
// One server process is the supported ledger writer. Appends are serialized,
// hash-chained, fsynced, and re-verified before status is reported.

import { createHash, randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { mkdir, readFile, realpath, readdir, lstat, writeFile, open } from "node:fs/promises";
import path from "node:path";

const allowedExtensions = new Set([
  ".md", ".txt", ".json", ".yaml", ".yml", ".toml",
  ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
  ".py", ".sh", ".ps1", ".html", ".css", ".sql"
]);
const blockedSegments = new Set([
  ".git", "node_modules", ".venv", "venv", ".next", "dist",
  "secrets", "credentials", "private", "vendor", "cryptic-ingest"
]);
const blockedNames = /(^|\/)\.env($|\.)|(^|\.)id_rsa$|\.pem$|\.p12$|\.pfx$|\.key$|secret|credential|token|password/i;
const ZERO_HASH = "0".repeat(64);

function boundedInteger(name, fallback, minimum, maximum) {
  const raw = process.env[name];
  const value = raw === undefined || raw === "" ? fallback : Number(raw);
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new Error(name + " must be an integer from " + minimum + " through " + maximum);
  }
  return value;
}

const maxFileBytes = boundedInteger("CRYPTIC_INGEST_MAX_FILE_BYTES", 1048576, 1, 16777216);
const chunkChars = boundedInteger("CRYPTIC_INGEST_CHUNK_CHARS", 6000, 256, 20000);
const overlapChars = boundedInteger("CRYPTIC_INGEST_OVERLAP_CHARS", 400, 0, Math.floor(chunkChars / 2));
const maxChunksPerObservation = 10000;
const maxMetadataBytes = boundedInteger("CRYPTIC_INGEST_MAX_METADATA_BYTES", 16384, 1, 65536);
const maxLedgerBytes = boundedInteger("CRYPTIC_INGEST_MAX_LEDGER_BYTES", 134217728, 1, 536870912);

const rootPath = () => path.resolve(process.env.CRYPTIC_INGEST_ROOT || process.cwd());
const storePath = () => path.resolve(process.env.CRYPTIC_INGEST_DIR || path.join(process.cwd(), "var", "cryptic-ingest"));
const ledgerPath = () => path.join(storePath(), "observations.jsonl");

function digest(text) {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function normalizeJson(value, field = "metadata") {
  if (value === null || typeof value === "string" || typeof value === "boolean") return value;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError(field + " contains a non-finite number");
    return value;
  }
  if (Array.isArray(value)) return value.map((item, index) => normalizeJson(item, field + "[" + index + "]"));
  if (typeof value === "object") {
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new TypeError(field + " must contain plain JSON objects");
    }
    const result = Object.create(null);
    for (const key of Object.keys(value).sort()) {
      if (["__proto__", "constructor", "prototype"].includes(key)) {
        throw new TypeError(field + " contains a forbidden object key");
      }
      if (/secret|credential|password|token|private[_-]?key|api[_-]?key/i.test(key)) {
        throw new TypeError(field + " contains a sensitive metadata key");
      }
      result[key] = normalizeJson(value[key], field + "." + key);
    }
    return result;
  }
  throw new TypeError(field + " must be JSON-compatible");
}

function canonicalJson(value) {
  return JSON.stringify(normalizeJson(value, "ledger_record"));
}

function normalizeMetadata(metadata) {
  if (!metadata || typeof metadata !== "object" || Array.isArray(metadata)) {
    throw new TypeError("metadata must be a plain object");
  }
  const normalized = normalizeJson(metadata);
  if (Buffer.byteLength(JSON.stringify(normalized), "utf8") > maxMetadataBytes) {
    throw new Error("metadata exceeds configured size limit");
  }
  return normalized;
}

function validateSource(source) {
  if (typeof source !== "string" || !source.trim() || source.length > 500) {
    throw new TypeError("source must be a non-empty string of at most 500 characters");
  }
  return source;
}

export function splitChunks(text) {
  if (typeof text !== "string") throw new TypeError("text must be a string");
  const points = Array.from(text);
  const chunks = [];
  const step = chunkChars - overlapChars;
  for (let start = 0; start < points.length; start += step) {
    const end = Math.min(points.length, start + chunkChars);
    chunks.push({
      content: points.slice(start, end).join(""),
      start_char: start,
      end_char: end
    });
    if (end >= points.length) break;
  }
  return chunks;
}

let ledgerQueue = Promise.resolve();
let ledgerCache = null;

function serializeLedgerAppend(task) {
  const result = ledgerQueue.then(task, task);
  ledgerQueue = result.then(() => undefined, () => undefined);
  return result;
}

async function readLedgerState(forceVerify = false) {
  await mkdir(storePath(), { recursive: true });
  let info;
  try {
    info = await lstat(ledgerPath());
  } catch (error) {
    if (error.code === "ENOENT") {
      ledgerCache = { path: ledgerPath(), bytes: 0, count: 0, lastHash: ZERO_HASH, mtimeMs: 0 };
      return ledgerCache;
    }
    throw error;
  }
  if (info.isSymbolicLink() || !info.isFile()) throw new Error("ingestion ledger must be a regular non-symlink file");
  if (info.size > maxLedgerBytes) throw new Error("ingestion ledger exceeds configured size limit");
  if (!forceVerify && ledgerCache && ledgerCache.path === ledgerPath()
      && ledgerCache.bytes === info.size && ledgerCache.mtimeMs === info.mtimeMs) {
    return ledgerCache;
  }

  const raw = await readFile(ledgerPath(), "utf8");
  if (raw && !raw.endsWith("\n")) throw new Error("ingestion ledger has an incomplete final record");
  const lines = raw ? raw.slice(0, -1).split("\n") : [];
  let previousHash = ZERO_HASH;
  let count = 0;
  for (const line of lines) {
    if (!line) throw new Error("ingestion ledger contains an empty record line");
    let record;
    try { record = JSON.parse(line); }
    catch { throw new Error("ingestion ledger contains invalid JSON at record " + (count + 1)); }
    if (!record || typeof record !== "object" || Array.isArray(record)) {
      throw new Error("ingestion ledger record is not an object");
    }
    const recordHash = record.record_hash;
    const payload = { ...record };
    delete payload.record_hash;
    if (payload.previous_hash !== previousHash) {
      throw new Error("ingestion ledger hash-chain predecessor mismatch at record " + (count + 1));
    }
    if (typeof recordHash !== "string" || !/^[a-f0-9]{64}$/.test(recordHash)
        || digest(canonicalJson(payload)) !== recordHash) {
      throw new Error("ingestion ledger record hash mismatch at record " + (count + 1));
    }
    previousHash = recordHash;
    count += 1;
  }
  ledgerCache = { path: ledgerPath(), bytes: info.size, count, lastHash: previousHash, mtimeMs: info.mtimeMs };
  return ledgerCache;
}

async function appendLedgerRecords(records) {
  return serializeLedgerAppend(async () => {
    const state = await readLedgerState(false);
    let previousHash = state.lastHash;
    const lines = records.map(record => {
      const payload = { ...record, previous_hash: previousHash };
      const recordHash = digest(canonicalJson(payload));
      previousHash = recordHash;
      return canonicalJson({ ...payload, record_hash: recordHash });
    });
    const serialized = lines.join("\n") + "\n";
    const appendBytes = Buffer.byteLength(serialized, "utf8");
    if (state.bytes + appendBytes > maxLedgerBytes) {
      throw new Error("ingestion ledger would exceed configured size limit");
    }

    const flags = constants.O_APPEND | constants.O_CREAT | constants.O_WRONLY | (constants.O_NOFOLLOW || 0);
    const handle = await open(ledgerPath(), flags, 0o600);
    try {
      try {
        await handle.chmod(0o600);
      } catch (error) {
        if (process.platform !== "win32") throw error;
      }
      await handle.writeFile(serialized, "utf8");
      await handle.sync();
    } finally {
      await handle.close();
    }
    const info = await lstat(ledgerPath());
    ledgerCache = {
      path: ledgerPath(),
      bytes: info.size,
      count: state.count + records.length,
      lastHash: previousHash,
      mtimeMs: info.mtimeMs
    };
    return ledgerCache;
  });
}

async function appendObservation({ source, text, mediaType = "text/plain", metadata = {} }) {
  if (typeof text !== "string" || text.length === 0) throw new TypeError("Non-empty text is required");
  if (Buffer.byteLength(text, "utf8") > maxFileBytes) throw new Error("Ingestion payload exceeds configured size limit");
  source = validateSource(source);
  if (typeof mediaType !== "string" || !mediaType || mediaType.length > 128) {
    throw new TypeError("mediaType must be a non-empty string of at most 128 characters");
  }
  metadata = normalizeMetadata(metadata);
  const sourceDigest = digest(text);
  const chunks = splitChunks(text);
  if (chunks.length > maxChunksPerObservation) throw new Error("Ingestion payload would create too many chunks");
  const ingestedAt = new Date().toISOString();
  const observationId = randomUUID();
  const records = chunks.map((chunk, index) => ({
    schema: "cryptic.observation.v2",
    observation_id: observationId,
    chunk_id: randomUUID(),
    ingested_at: ingestedAt,
    source,
    source_sha256: sourceDigest,
    content_sha256: digest(chunk.content),
    media_type: mediaType,
    chunk_index: index,
    chunk_count: chunks.length,
    chunk_start_char: chunk.start_char,
    chunk_end_char: chunk.end_char,
    content: chunk.content,
    metadata
  }));
  const state = await appendLedgerRecords(records);
  return {
    accepted: true,
    source,
    source_sha256: sourceDigest,
    chunk_count: records.length,
    ingested_at: ingestedAt,
    ledger: ledgerPath(),
    ledger_last_hash: state.lastHash,
    ledger_record_count: state.count
  };
}

export async function ingestText({ text, source = "operator:text", metadata = {} }) {
  return appendObservation({ text, source, metadata });
}

export async function ingestFile({ relativePath }) {
  if (typeof relativePath !== "string" || !relativePath.trim()) throw new TypeError("relative_path is required");
  if (relativePath.includes("\0") || relativePath.includes("\\") || path.isAbsolute(relativePath)) {
    throw new Error("Absolute, backslash, or NUL-containing paths are not accepted");
  }
  const rawSegments = relativePath.split("/");
  if (rawSegments.some(segment => !segment || segment === "." || segment === "..")
      || /^[A-Za-z]:/.test(rawSegments[0])) {
    throw new Error("Non-canonical, drive, or traversal paths are rejected");
  }
  const normalized = path.normalize(relativePath);
  const segments = normalized.split(/[\\/]+/).filter(Boolean);
  if (segments.some(segment => blockedSegments.has(segment.toLowerCase()) || blockedNames.test(segment))) {
    throw new Error("Path is excluded by the ingestion safety policy");
  }

  const root = await realpath(rootPath());
  const candidate = path.resolve(root, normalized);
  const relative = path.relative(root, candidate);
  if (!relative || relative.startsWith("..") || path.isAbsolute(relative)) {
    throw new Error("Path must resolve to a file inside CRYPTIC_INGEST_ROOT");
  }

  const actualPath = await realpath(candidate);
  const actualRelative = path.relative(root, actualPath);
  if (actualRelative.startsWith("..") || path.isAbsolute(actualRelative)) {
    throw new Error("Symlink target escapes the ingestion root");
  }
  if (blockedNames.test(path.basename(actualPath))) throw new Error("File name is excluded by the ingestion safety policy");
  const extension = path.extname(actualPath).toLowerCase();
  if (!allowedExtensions.has(extension)) throw new Error("File extension is not ingestible: " + (extension || "(none)"));

  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW || 0);
  const handle = await open(actualPath, flags);
  try {
    const info = await handle.stat();
    if (!info.isFile()) throw new Error("Only regular files can be ingested");
    if (info.size > maxFileBytes) throw new Error("File exceeds " + maxFileBytes + " byte limit");
    const bytes = await handle.readFile();
    if (bytes.length > maxFileBytes) throw new Error("File exceeds configured size limit after read");
    const text = bytes.toString("utf8");
    if (!Buffer.from(text, "utf8").equals(bytes)) throw new Error("File is not valid UTF-8 text");
    return appendObservation({
      source: "file:" + actualRelative.split(path.sep).join("/"),
      text,
      mediaType: extension,
      metadata: { relative_path: actualRelative.split(path.sep).join("/"), bytes: info.size }
    });
  } finally {
    await handle.close();
  }
}

export async function buildRepositoryManifest({ maxFiles = 5000, maxTotalBytes = 104857600 } = {}) {
  if (typeof maxFiles !== "number" || !Number.isSafeInteger(maxFiles) || maxFiles < 1 || maxFiles > 10000) {
    throw new Error("maxFiles must be an integer from 1 through 10000");
  }
  if (typeof maxTotalBytes !== "number" || !Number.isSafeInteger(maxTotalBytes)
      || maxTotalBytes < 1 || maxTotalBytes > 536870912) {
    throw new Error("maxTotalBytes must be an integer from 1 through 536870912");
  }
  const root = await realpath(rootPath());
  const entries = [];
  const skipped = { excluded_path: 0, unsupported_type: 0, unsupported_extension: 0, oversized: 0, unreadable: 0 };
  let totalBytes = 0;
  let truncated = false;

  async function walk(directory, depth = 0) {
    if (entries.length >= maxFiles || totalBytes >= maxTotalBytes) {
      truncated = true;
      return;
    }
    if (depth > 64) {
      skipped.excluded_path++;
      return;
    }
    let children;
    try { children = await readdir(directory, { withFileTypes: true }); }
    catch { skipped.unreadable++; return; }

    children.sort((a, b) => a.name.localeCompare(b.name));
    for (const child of children) {
      if (entries.length >= maxFiles || totalBytes >= maxTotalBytes) {
        truncated = true;
        break;
      }
      if (blockedSegments.has(child.name.toLowerCase()) || blockedNames.test(child.name)) {
        skipped.excluded_path++;
        continue;
      }
      const absolute = path.join(directory, child.name);
      let info;
      try { info = await lstat(absolute); }
      catch { skipped.unreadable++; continue; }
      if (info.isSymbolicLink()) {
        skipped.excluded_path++;
        continue;
      }
      if (info.isDirectory()) {
        await walk(absolute, depth + 1);
        continue;
      }
      if (!info.isFile()) {
        skipped.unsupported_type++;
        continue;
      }
      const extension = path.extname(child.name).toLowerCase();
      if (!allowedExtensions.has(extension)) {
        skipped.unsupported_extension++;
        continue;
      }
      if (info.size > maxFileBytes || totalBytes + info.size > maxTotalBytes) {
        skipped.oversized++;
        continue;
      }
      try {
        const content = await readFile(absolute);
        if (content.length > maxFileBytes) {
          skipped.oversized++;
          continue;
        }
        const relativePath = path.relative(root, absolute).split(path.sep).join("/");
        entries.push({
          path: relativePath,
          bytes: content.length,
          sha256: createHash("sha256").update(content).digest("hex"),
          extension,
          modified_at: info.mtime.toISOString()
        });
        totalBytes += content.length;
      } catch {
        skipped.unreadable++;
      }
    }
  }

  await walk(root);
  entries.sort((a, b) => a.path.localeCompare(b.path));
  const createdAt = new Date().toISOString();
  const canonical = JSON.stringify(entries);
  const manifest = {
    schema: "cryptic.repository-manifest.v1",
    created_at: createdAt,
    root_label: path.basename(root),
    file_count: entries.length,
    total_bytes: totalBytes,
    truncated,
    skipped,
    entries,
    manifest_sha256: digest(canonical)
  };
  await mkdir(storePath(), { recursive: true });
  const destination = path.join(storePath(), "repository-manifest.json");
  await writeFile(destination, JSON.stringify(manifest, null, 2) + "\n", { encoding: "utf8", mode: 0o600 });
  return {
    created: true,
    manifest: destination,
    manifest_sha256: manifest.manifest_sha256,
    file_count: manifest.file_count,
    total_bytes: manifest.total_bytes,
    truncated: manifest.truncated,
    skipped: manifest.skipped,
    preview: entries.slice(0, 20)
  };
}

export async function ingestionStatus() {
  const state = await readLedgerState(true);
  return {
    configured: true,
    ledger: ledgerPath(),
    bytes: state.bytes,
    observation_chunks: state.count,
    last_record_hash: state.lastHash,
    integrity: "verified"
  };
}
