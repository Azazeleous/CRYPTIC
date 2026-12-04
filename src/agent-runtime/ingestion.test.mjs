import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";

const originalRoot = process.env.CRYPTIC_INGEST_ROOT;
const originalStore = process.env.CRYPTIC_INGEST_DIR;
const temp = await mkdtemp(path.join(os.tmpdir(), "cryptic-ingestion-test-"));
process.env.CRYPTIC_INGEST_ROOT = path.join(temp, "root");
process.env.CRYPTIC_INGEST_DIR = path.join(temp, "store");
await mkdir(process.env.CRYPTIC_INGEST_ROOT, { recursive: true });

const { ingestText, ingestFile, ingestionStatus, splitChunks } = await import("./ingestion.mjs");

test("chunking preserves Unicode code points and exact source offsets", () => {
  const source = "a".repeat(5999) + "😀" + "b".repeat(100);
  const chunks = splitChunks(source);
  const points = Array.from(source);
  assert.ok(chunks.length > 1);
  for (const chunk of chunks) {
    assert.equal(chunk.content, points.slice(chunk.start_char, chunk.end_char).join(""));
  }
  assert.equal(chunks[0].content.endsWith("😀"), true);
});

test("concurrent text ingestion produces a valid serialized hash chain", async () => {
  const results = await Promise.all([
    ingestText({ text: "Pearl origin", source: "atlas:pearl" }),
    ingestText({ text: "Graphing alias", source: "atlas:graphing" }),
    ingestText({ text: "Lifeline operator", source: "atlas:lifeline" })
  ]);
  assert.equal(results.length, 3);
  const status = await ingestionStatus();
  assert.equal(status.integrity, "verified");
  assert.equal(status.observation_chunks, 3);
  assert.equal(status.bytes > 0, true);
  assert.match(status.last_record_hash, /^[a-f0-9]{64}$/);
  const raw = await readFile(status.ledger, "utf8");
  const records = raw.trim().split("\n").map(line => JSON.parse(line));
  assert.equal(records.length, 3);
  assert.equal(records[0].previous_hash, "0".repeat(64));
  assert.equal(records[1].previous_hash, records[0].record_hash);
  assert.equal(records[2].previous_hash, records[1].record_hash);
  assert.equal(records[0].schema, "cryptic.observation.v2");
});

test("metadata and source fields reject coercion and secret-like keys", async () => {
  await assert.rejects(() => ingestText({ text: "x", source: { label: "object" } }), /source must be/);
  await assert.rejects(() => ingestText({ text: "x", metadata: [] }), /metadata must be/);
  await assert.rejects(() => ingestText({ text: "x", metadata: { api_key: "not-stored" } }), /sensitive metadata key/);
  const prototypePayload = JSON.parse('{"__proto__":{"polluted":true}}');
  await assert.rejects(() => ingestText({ text: "x", metadata: prototypePayload }), /forbidden object key/);
});

test("file ingestion rejects traversal and symlink escapes", async (t) => {
  const root = process.env.CRYPTIC_INGEST_ROOT;
  const outside = path.join(temp, "outside.md");
  await writeFile(outside, "outside");
  await assert.rejects(() => ingestFile({ relativePath: "../outside.md" }), /traversal/);
  await assert.rejects(() => ingestFile({ relativePath: "C:/outside.md" }), /Absolute|drive/);
  await assert.rejects(() => ingestFile({ relativePath: "folder//file.md" }), /Non-canonical/);
  await assert.rejects(() => ingestFile({ relativePath: "folder\\escape.md" }), /backslash/);
  try {
    await symlink(outside, path.join(root, "escape.md"));
  } catch (error) {
    if (process.platform === "win32" && ["EPERM", "EACCES"].includes(error.code)) {
      t.skip("Windows runner does not permit creating symlinks");
      return;
    }
    throw error;
  }
  await assert.rejects(() => ingestFile({ relativePath: "escape.md" }), /escapes/);
});

test("ledger corruption is surfaced and blocks further append", async () => {
  const corruptDir = path.join(temp, "corrupt-store");
  process.env.CRYPTIC_INGEST_DIR = corruptDir;
  await mkdir(corruptDir, { recursive: true });
  await writeFile(path.join(corruptDir, "observations.jsonl"), "{\"broken\":true}\n");
  await assert.rejects(() => ingestionStatus(), /hash-chain|hash mismatch/);
  await assert.rejects(() => ingestText({ text: "must not append" }), /hash-chain|hash mismatch/);
});

test.after(async () => {
  if (originalRoot === undefined) delete process.env.CRYPTIC_INGEST_ROOT;
  else process.env.CRYPTIC_INGEST_ROOT = originalRoot;
  if (originalStore === undefined) delete process.env.CRYPTIC_INGEST_DIR;
  else process.env.CRYPTIC_INGEST_DIR = originalStore;
  await rm(temp, { recursive: true, force: true });
});
