import { createHash } from "node:crypto";
import { spawn } from "bun";

const MAGIC = Buffer.from("IKC2");
const END_MAGIC = Buffer.from("IKE1");
const VERSION = 1;
const CODEC_DEFLATE = 1;
const CHUNK_BYTES = 8 * 1024 * 1024;
const MAX_INPUT_BYTES = 1024 * 1024 * 1024;

async function deflateChunk(input: Uint8Array): Promise<Buffer> {
  const compressor = new CompressionStream("deflate");
  const writer = compressor.writable.getWriter();
  await writer.write(input);
  await writer.close();
  return Buffer.from(await new Response(compressor.readable).arrayBuffer());
}

async function main() {
  const inputPath = Bun.argv[2];
  if (!inputPath) {
    throw new Error("usage: bun run scripts/io_kompress_producer.ts <input-file>");
  }

  const file = Bun.file(inputPath);
  if (!(await file.exists())) throw new Error("input_file_not_found");
  if (file.size > MAX_INPUT_BYTES) throw new Error("input_file_exceeds_1GiB_pipeline_limit");

  const worker = spawn(
    ["uv", "run", "--no-project", "python", "-m", "src.ingestion.io_kompress_pipeline"],
    { stdin: "pipe", stdout: "pipe", stderr: "inherit" },
  );

  const frameHeader = Buffer.alloc(10);
  MAGIC.copy(frameHeader, 0);
  frameHeader.writeUInt8(VERSION, 4);
  frameHeader.writeUInt8(CODEC_DEFLATE, 5);
  frameHeader.writeUInt32BE(CHUNK_BYTES, 6);
  worker.stdin.write(frameHeader);
  worker.stdin.flush();

  const wholeHash = createHash("sha256");
  let chunkCount = 0;
  let compressedBytes = 0;

  for (let offset = 0; offset < file.size; offset += CHUNK_BYTES) {
    const end = Math.min(offset + CHUNK_BYTES, file.size);
    const raw = Buffer.from(await file.slice(offset, end).arrayBuffer());
    const compressed = await deflateChunk(raw);
    const chunkHash = createHash("sha256").update(raw).digest();
    const record = Buffer.alloc(40);
    record.writeUInt32BE(raw.byteLength, 0);
    record.writeUInt32BE(compressed.byteLength, 4);
    chunkHash.copy(record, 8);

    worker.stdin.write(record);
    worker.stdin.write(compressed);
    worker.stdin.flush();
    wholeHash.update(raw);
    chunkCount += 1;
    compressedBytes += compressed.byteLength;
  }

  const terminator = Buffer.alloc(40);
  worker.stdin.write(terminator);

  const footer = Buffer.concat([END_MAGIC, wholeHash.digest()]);
  worker.stdin.write(footer);
  worker.stdin.flush();
  worker.stdin.end();

  const [exitCode, output] = await Promise.all([
    worker.exited,
    new Response(worker.stdout).text(),
  ]);

  if (exitCode !== 0) throw new Error(`python_worker_failed_${exitCode}`);
  const receipt = JSON.parse(output);
  console.log(JSON.stringify({
    producer: "bun",
    worker: "uv/python",
    source_file: inputPath,
    source_bytes: file.size,
    chunk_bytes: CHUNK_BYTES,
    chunk_count: chunkCount,
    compressed_payload_bytes: compressedBytes,
    receipt,
  }, null, 2));
}

await main();