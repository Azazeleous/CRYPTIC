# CRYPTIC Bitcoin Core Solo Mining

## Scope and authority

This package implements the CRYPTIC-side solo-mining workflow. It does not use
Stratum or a mining pool. Bitcoin Core remains the authoritative source of
chain state, block templates, and block acceptance/rejection.

The runtime:

1. Authenticates to Bitcoin Core JSON-RPC using its local cookie file or
   explicitly supplied \`BITCOIN_RPC_USER\` and \`BITCOIN_RPC_PASSWORD\`.
2. Checks the connected chain, initial-block-download state, and payout
   address script.
3. Requests a SegWit-aware block template with \`getblocktemplate\`.
4. Constructs the BIP34-height coinbase transaction, optional witness
   commitment output, transaction Merkle root, and exact 80-byte header.
5. Uses CRYPTIC's SHA-256d nonce scanner over a bounded 32-bit nonce interval.
6. Independently recomputes any candidate before assembling the complete block.
7. Submits the serialized block using \`submitblock\`.
8. Appends a hash-chained receipt and persists the nonce/extranonce checkpoint.

No private key, seed phrase, or wallet signing operation is needed by CRYPTIC.
The configured payout address is used only to obtain its scriptPubKey from
Bitcoin Core's \`validateaddress\`; the node validates block consensus.

## Install and configure

Python 3.10+ is required. The mining runtime uses the Python standard library
and CRYPTIC's existing SHA-256d engine.

Copy the example configuration:

\`\`\`sh
cp configs/bitcoin-core-solo.example.json configs/bitcoin-core-solo.json
\`\`\`

Set \`payout_address\` to an address you control and confirm it belongs to the
same network as \`expected_chain\`. Do not commit the live configuration.
The example deliberately contains no payout address or credentials.

For a local mainnet node, the default RPC endpoint is
\`http://127.0.0.1:8332\` and the default cookie is \`~/.bitcoin/.cookie\`.
For testnet, testnet4, or regtest, set \`cookie_file\` to the chain-specific
cookie path under your Bitcoin Core data directory. The cookie is read at
runtime and is never printed or copied into receipts.

Remote RPC over plain HTTP is rejected. If using a remote node, configure an
HTTPS endpoint and protect it with network controls. Alternatively set both
\`BITCOIN_RPC_USER\` and \`BITCOIN_RPC_PASSWORD\` in the process environment;
never place those values in Git-tracked configuration.

Bitcoin Core must have RPC enabled and permit the local client. For mainnet,
wait for initial block download to finish before starting the miner.

The package can optionally supervise a locally installed Bitcoin Core process.
Set `manage_bitcoind` to `true`, set `bitcoind_path` to the installed
`bitcoind` executable, and set `datadir` / `bitcoin_conf` as needed. The
supervisor starts only a local node, refuses to launch a duplicate when the
configured RPC endpoint is already responding, records console output in
`var/solo/bitcoind.log`, waits for RPC readiness, and stops only the process it
created. It does not download or install Bitcoin Core binaries or blockchain
data; install Bitcoin Core from its official distribution and verify its
release signatures independently. Leave `manage_bitcoind` false when using an
already-running node.

## Run

One bounded scan cycle:

\`\`\`sh
python -m src.mining.bitcoin_core_solo --config configs/bitcoin-core-solo.json --once
\`\`\`

Continuous bounded scanning with graceful Ctrl-C shutdown:

\`\`\`sh
python -m src.mining.bitcoin_core_solo --config configs/bitcoin-core-solo.json
\`\`\`

The command can also be invoked as:

\`\`\`sh
python scripts/cryptic-solo.py --config configs/bitcoin-core-solo.json
\`\`\`

Each cycle scans at most \`max_attempts_per_cycle\` nonce values. The checkpoint
records the next nonce and extranonce for the current template. A changed
template identity resets the search coordinates. When the 32-bit nonce space
is exhausted, the runtime advances the coinbase extranonce and timestamp.

The process is deliberately fail-closed: RPC errors, chain mismatches,
invalid payout addresses, malformed templates, corrupted checkpoints, or
receipt-ledger integrity failures stop the run.

## State and receipts

Default state directory: \`var/solo/\`

- \`checkpoint.json\`: current template identity, next nonce, extranonce, and
  timestamp. Rebuildable execution state; not proof of a block.
- \`receipts.jsonl\`: append-only, SHA-256 hash-chained block submission
  receipts. It records the node's exact \`submitblock\` result.
- Optional Parquet exports remain analytics projections; the JSONL ledger is
  authoritative.

A receipt with \`node_reported_accepted=true\` means the connected Bitcoin Core
node returned the acceptance response for \`submitblock\`. It does not by itself
prove that the block became the best chain tip or earned a spendable reward.
Confirm the block hash and height against the node's chain using
\`getblockheader\` / \`getblockchaininfo\`.

## Regtest acceptance gate

Before mainnet operation, run Bitcoin Core in an isolated regtest data
directory, configure a regtest payout address, and use the matching regtest
cookie. Generate initial regtest blocks to mature a spendable wallet balance
if required by the node's wallet policy. Set \`expected_chain\` to \`regtest\`,
then run the miner against the real local regtest node.

A release gate should capture:

- \`getblockchaininfo\` showing \`chain=regtest\` and no initial block download.
- A valid \`validateaddress\` result and scriptPubKey for the configured payout.
- The exact template height and previous block hash.
- CRYPTIC's candidate hash and independently verified target comparison.
- The node's \`submitblock\` response.
- \`getblockheader <hash>\` confirming the accepted block and its height.
- Receipt-ledger verification after process restart.

The repository CI tests deterministic serialization, target, and receipt
primitives. They do not claim a live Bitcoin Core integration test unless a
real regtest node is explicitly provisioned and exercised.

## Operational reality

The runtime is a CPU-based reference integration. Bitcoin mainnet proof-of-work
is highly competitive and is ordinarily performed with specialized ASIC
hardware. A correctly functioning CPU miner can run and submit a valid block
if it finds one, but a successful build or test is not evidence of a likely
mainnet reward. Keep resource limits conservative and monitor temperature,
power, storage, and node health.
