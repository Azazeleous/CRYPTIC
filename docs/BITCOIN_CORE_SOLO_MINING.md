# Bitcoin Core solo-mining execution path

`src/mining/bitcoin_core_miner.py` is the Bitcoin Core execution adapter for the existing CRYPTIC mining engine.

It connects the existing SHA-256d proof scanner and forensic receipt conventions to a real Bitcoin Core `getblocktemplate` / `submitblock` cycle:

1. Fetch a current block template and derive the consensus target from its `bits` field.
2. Decode the configured mainnet P2SH payout address and construct the coinbase payout script.
3. Build the BIP34 coinbase transaction, include the template's witness commitment when supplied, and calculate its txid from stripped serialization.
4. Reconstruct the transaction Merkle root and exact 80-byte Bitcoin header.
5. Cache the SHA-256 prefix context for the first 64 header bytes and scan disjoint NCSV lanes `n0 + lane + k*4`.
6. Independently recompute the winning header with the reference SHA-256d verifier; create and validate the NCBRE frame; extract the nonce from bytes 76–79.
7. Assemble the full block, submit it to Bitcoin Core, query the returned block hash, and distinguish active-chain, stale/side-chain, unknown, and rejected outcomes.
8. Append a canonical JSONL forensic receipt with a previous-record hash and `fsync`.

## Consensus boundary

The Bitcoin header remains exactly 80 bytes and the proof is Bitcoin SHA-256d. HCCGN, AXS, Hamiltonian routing, four-lane custom SHA-256, and thermodynamic/Bellman scheduling are coordination or separate proof profiles. They may allocate resources, route, or audit; they must not modify Bitcoin header bytes, target semantics, or SHA-256d output.

The cached first-64-byte prefix is reusable only while those bytes remain unchanged. A changed coinbase extranonce changes the coinbase txid and Merkle root, so the header prefix must be rebuilt.

## Run

Mainnet defaults to the supplied payout address and local Bitcoin Core RPC:

`python -m src.mining.bitcoin_core_miner --network main --max-attempts 1000000 --workers 4`

Regtest requires a regtest P2SH address and a regtest cookie:

`python -m src.mining.bitcoin_core_miner --network regtest --payout-address <REGTEST_P2SH_ADDRESS>`

The RPC cookie is read from Bitcoin Core's cookie file; credentials are not embedded in source or receipts. RPC is expected on localhost. This command performs a bounded nonce window. A `nonce_window_exhausted` result is a valid no-hit receipt, not a mined block. Only Bitcoin Core's submission response and subsequent block lookup can establish network acceptance.

Python's reference scanner is correctness-oriented, not competitive with ASIC hardware. A real mainnet solo reward is probabilistic and depends on aggregate hashrate; no fixed leading-zero count or network-hashrate estimate substitutes for the target supplied by the current block template.
