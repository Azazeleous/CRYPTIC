# USB SHA-256d LAN Gateway v1

Status: source implementation added; physical ASIC driver and live network operation remain hardware-gated.

CRYPTIC owns device adapters, physical worker telemetry, Bitcoin header recomputation, and local receipt production. NEXUS owns node enrollment, job routing, capacity allocation, and fleet health. NCBRE owns Bitcoin template provenance, target conversion, pool submission evidence, and chain evidence. Sentinel owns portable receipt schemas and provenance indexing. ADAM owns independent evidence review. Unity is an operator visualization client only.

The new source module provides a vendor-driver interface, mTLS-only HTTPS listener bound to a literal private/loopback IP, client-certificate identity and adapter allowlists, bounded JSON jobs, exact Bitcoin header construction, independent SHA256d recomputation, and SQLite WAL/FULL receipt persistence with a domain-separated SHA-256 append chain.

USB VID/PID discovery alone does not establish a mining protocol. ASICs differ by controller, firmware, framing, midstate layout, clocking, work rollover, and result encoding. A supported driver must be reviewed, pinned, and explicitly registered. Unknown hardware remains unsupported; no generic command is sent to it.

The job carries job/network/adapter IDs, the 76-byte serialized header prefix, share and Bitcoin network targets as 64-digit hex integers, a half-open uint32 nonce range, and expiry. The adapter returns a nonce and measured attempt count plus optional device serial, firmware, telemetry digest, and attestation reference. The gateway reconstructs the 80-byte header and verifies it independently.

WORK_VERIFIED means the recomputed proof meets the share target. NETWORK_TARGET_CANDIDATE means it also meets the supplied Bitcoin network target; it remains only a candidate header. Pool submission, pool acceptance, full-block consensus validation, propagation, active-chain inclusion, and confirmations are separate NCBRE observations. This gateway never emits POOL_ACCEPTED, NETWORK_ACCEPTED, or CHAIN_CONFIRMED.

SQLite WAL/FULL is application-level tamper evidence, not WORM media or proof against a privileged host administrator. Replicate exports to a separately administered durable store and verify hashes on read-back. Do not mount one writable sparsebundle simultaneously on multiple hosts; use one writer and replicate closed/checkpointed bundles or individual receipt objects.

Before production driver status, record exact miner model, USB VID/PID, chipset/controller, firmware, driver source/license/version/checksum, actual device inventory, a real bounded work run, independently reproduced nonce, measured attempts/duration/hashes per second, thermal/power telemetry if exposed, reconnect/stale-job/restart behavior, and pool receipt if submission is enabled. No physical ASIC is claimed connected or mining by this source addition alone.
