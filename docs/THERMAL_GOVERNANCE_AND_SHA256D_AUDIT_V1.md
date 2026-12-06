# Thermal-Constrained Mining and SHA-256d End-of-Block Audit v1

## Placement and execution boundary

The canonical implementation lives in `src/mining` and is called through
`GovernedMiningEngine`, a wrapper around the existing `UnifiedMiningEngine`.
It does not change SHA-256d, four-lane SHA-256, or HCCGN consensus preimages,
serialization, target comparisons, or nonce scheduling.

## Thermal constraint

A caller must inject a measured `PowerSample` containing watts, sensor source,
monotonic observation time, and uncertainty. Missing, invalid, future, or stale
samples fail closed. The admission bound is:

`P_upper = P_measured + uncertainty_watts`

The projected dual update is:

`lambda <- max(0, lambda + alpha_lambda * (P_upper - P_max))`

The multiplier rises above the ceiling and falls toward zero below it. It is
updated once per mining request (episode). The helper `q_learning_update`
implements the corresponding constrained Q update:

`Q <- Q + eta * (R - lambda*P + gamma*max_a Q(next_state,a) - Q)`

Reward and power units must be normalized consistently; lambda has the units
needed to convert watts into the reward scale.

**Scope limitation:** this first integration is a preflight admission gate.
It does not measure or throttle power continuously while hashes are executing.
A hard continuous ceiling requires a live sensor plus chunk-boundary stop or
hardware/OS power actuator, tested on the target host. Until that exists, do
not describe this module as continuous thermal enforcement or production power
control.

The Landauer lower bound is `k_B*T*ln(2)*R_erase`, where `R_erase` is the
actual bit-erasure rate in bits/second. Clock frequency alone is not a valid
substitute for bit-erasure rate. Mechanical torque, lift, gravity, and thrust
terms belong only in a calibrated physical model with compatible units; they
must not be mixed into a compute-only miner's measured electrical power.

## SHA-256d end-of-block audit

For an 80-byte Bitcoin header, SHA-256 padding produces two 64-byte
compression blocks. The second SHA-256 pass hashes the 32-byte inner digest,
which pads to one compression block. The total is three compression blocks.

The audit independently constructs and checks the padding layout and 64-bit
big-endian message-length fields. It then flips each of the 640 input bits in
the serialized 80-byte header, recomputes SHA-256d, and reports output Hamming
distances and unchanged-digest count.

This is an avalanche diagnostic, not an inverse, not a proof of cryptographic
security, and not a hardware fault detector. It is intended for bounded
end-of-job/receipt diagnostics, not every nonce. Candidate acceptance remains
the existing independent full-header SHA-256d verifier.

## Tests

```bash
python -m unittest tests.test_thermal_governor tests.test_sha256d_audit -v
```

The existing `mining-engine-tests.yml` workflow discovers these tests through
the repository's normal unittest test pattern.
