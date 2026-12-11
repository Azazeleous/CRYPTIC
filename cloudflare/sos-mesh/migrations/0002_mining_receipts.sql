CREATE TABLE IF NOT EXISTS mining_receipts (
  receipt_sha256 TEXT PRIMARY KEY CHECK(length(receipt_sha256) = 64),
  receipt_id TEXT NOT NULL UNIQUE,
  job_id TEXT NOT NULL,
  network_id TEXT NOT NULL,
  adapter_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('WORK_VERIFIED','WORK_REJECTED','NETWORK_TARGET_CANDIDATE')),
  r2_key TEXT NOT NULL UNIQUE,
  nonce INTEGER NOT NULL CHECK(nonce >= 0 AND nonce <= 4294967295),
  nonce_start INTEGER NOT NULL CHECK(nonce_start >= 0 AND nonce_start <= 4294967295),
  nonce_end_exclusive INTEGER NOT NULL CHECK(nonce_end_exclusive > nonce_start AND nonce_end_exclusive <= 4294967296),
  block_hash TEXT NOT NULL CHECK(length(block_hash) = 64),
  local_ledger_sequence INTEGER NOT NULL,
  local_previous_hash TEXT NOT NULL CHECK(length(local_previous_hash) = 64),
  local_event_hash TEXT NOT NULL CHECK(length(local_event_hash) = 64),
  received_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mining_receipts_job ON mining_receipts(job_id);
CREATE INDEX IF NOT EXISTS idx_mining_receipts_network_status ON mining_receipts(network_id,status,received_at);
