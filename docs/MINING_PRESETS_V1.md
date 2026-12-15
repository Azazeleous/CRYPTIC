# CRYPTIC Mining Presets v1

The preset catalog separates coin consensus, proof kernel, pool transport, and reward accounting. A pool endpoint never selects or changes the coin's consensus rules.

| Preset | Proof algorithm | Native kernel | Consensus adapter |
|---|---|---|---|
| Bitcoin | SHA-256d | Enabled | 80-byte header, uint32 little-endian nonce |
| Bitcoin Cash | SHA-256d | Enabled | BCH-specific header and difficulty rules required |
| Litecoin | Scrypt N=1024,r=1,p=1 | Enabled | 80-byte header, uint32 little-endian nonce |
| Dogecoin | Scrypt N=1024,r=1,p=1 | Enabled | AuxPoW validation required for merged-mining blocks |
| Monero | RandomX | External runtime | RandomX VM and seed-height rules |
| Kaspa | kHeavyHash | External runtime | Kaspa block-template and target rules |
| Ethereum Classic | ETChash | External runtime | ETChash epoch/DAG rules |
| Zcash | Equihash 200,9 | External runtime | Equihash solution and header rules |
| Ravencoin | KawPoW | External runtime | KawPoW epoch/DAG rules |
| Ethereum / Solana | Proof of stake | Disabled | No proof-of-work mining preset |

## Pool transports

The TLS-only Stratum V1 client implements newline-delimited JSON requests for subscribe, authorize, and submit. Provider host, port, username environment variable, and password environment variable are supplied by operator configuration. No vendor hostname, worker credential, payout address, or token is embedded.

Stratum V2 and node getblocktemplate RPC are declared protocol options but require separate protocol implementations. The transport does not parse coin-specific jobs, construct coin-specific share preimages, or claim accepted shares; those operations belong to the consensus adapter and pool admission layer.

## Execution contract

- Mining is disabled unless explicitly started by an operator.
- Work ranges are finite and bounded.
- SHA-256d and Scrypt candidate results are recomputed independently by the selected kernel.
- A valid local target hit is a candidate, not a pool-accepted share or finalized block.
- Pool credentials are read from environment variables and never persisted in the preset catalog.
- Wallet signing and payout are separate capabilities; this package does not unlock wallets or sign transfers.
- HCCGN scheduling permutations remain scheduling-only and never alter proof bytes or targets.
