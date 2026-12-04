import test from "node:test";
import assert from "node:assert/strict";
import { gitBlobObjectSha, verifyManifestBinding } from "./github-ingest.mjs";

const commitSha = "a".repeat(40);
const manifestSha = "b".repeat(64);
const blobSha = "c".repeat(40);
const filePath = "src/example.mjs";

const manifest = {
  commit_sha: commitSha,
  manifest_sha256: manifestSha,
  entries: [{ path: filePath, git_blob_sha: blobSha }]
};

test("Git blob object hash uses the canonical NUL-delimited object header", () => {
  assert.equal(gitBlobObjectSha(Buffer.from("hello\n", "utf8")), "ce013625030ba8dba906f756967f9e9ca394464a");
});

test("manifest binding accepts the exact commit, manifest, path, and blob tuple", () => {
  const entry = verifyManifestBinding(manifest, {
    expectedCommitSha: commitSha,
    expectedManifestSha256: manifestSha,
    filePath,
    expectedBlobSha: blobSha
  });
  assert.equal(entry.path, filePath);
});

test("manifest binding rejects a moved branch or substituted commit", () => {
  assert.throws(() => verifyManifestBinding(manifest, {
    expectedCommitSha: "d".repeat(40),
    expectedManifestSha256: manifestSha,
    filePath,
    expectedBlobSha: blobSha
  }), /expected manifest commit/);
});

test("manifest binding rejects a changed manifest digest", () => {
  assert.throws(() => verifyManifestBinding(manifest, {
    expectedCommitSha: commitSha,
    expectedManifestSha256: "e".repeat(64),
    filePath,
    expectedBlobSha: blobSha
  }), /manifest digest mismatch/);
});

test("manifest binding rejects path and blob substitution", () => {
  assert.throws(() => verifyManifestBinding(manifest, {
    expectedCommitSha: commitSha,
    expectedManifestSha256: manifestSha,
    filePath: "src/other.mjs",
    expectedBlobSha: blobSha
  }), /not bound/);
  assert.throws(() => verifyManifestBinding(manifest, {
    expectedCommitSha: commitSha,
    expectedManifestSha256: manifestSha,
    filePath,
    expectedBlobSha: "f".repeat(40)
  }), /not bound/);
});
