# CRYPTIC Validation Update — 2026-12-03

## Merged
Seven pull requests were merged across six repositories. Exact merge SHAs and canonical paths are recorded in `portfolio/CRYPTIC_PORTFOLIO_STAGE_V1_2.json`.

## Follow-up fixes

### The Mint — PR #1
The Actions log exposed two issues:
1. `src/mining/__init__.py` imported `UNIVERSAL_MINING_DOMAINS`, but the copied `src/mining/universal.py` exported only `DOMAINS`. Added the compatibility alias `UNIVERSAL_MINING_DOMAINS = DOMAINS`.
2. The live EVM test requested genesis block `0x0` from a pruned RPC endpoint. Added an explicit `CRYPTIC_EVM_RPC_ARCHIVAL=1` gate for that test.

The prior run after the alias fix reached 696 tests and failed only on the live genesis-history request from the pruned provider. The archive gate fix is committed, but a new run for that exact head has not yet been observed. PR #1 remains open.

### DeFi — PR #2
Added `.github/workflows/cryptic-evm-discovery-check.yml` to run TypeScript/Vite build validation. The first attempt failed before dependency installation because `setup-node` npm caching requires a lockfile, and this repository has no `package-lock.json`. Removed the cache requirement. A new run for the corrected workflow commit has not yet been observed. PR #2 remains open.

### Browser dashboard — PR #33
Four existing Actions workflows still report failure. GitHub returned no step summaries and the job-log download endpoint returned 404. No code-level failure has been isolated, so PR #33 remains open pending reproducible validation.

## Source-to-feature maps
All ten original review branches received additive path maps linking features to functions/contracts, repository paths, consumers, and source URLs. No source files or branches were deleted.

## Merge boundary
Merged contracts and documentation do not imply active production workers. The browser dashboard, The Mint port, and DeFi EVM route remain unmerged until their current heads have verifiable passing checks.
