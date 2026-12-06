# CRYPTIC Multi-Engine Mining and Numerical Fault Guards v1

## Multi-engine SHA-256d execution

MultiEngineMiningCoordinator connects the existing finite-window sha256d-80-v1 profile to a parent/worker architecture without changing consensus bytes. The caller supplies the canonical 80-byte header, target, start nonce, and finite attempt budget.

The half-open nonce window is split into balanced, contiguous, disjoint partitions. Each partition is executed by an OS process invoking UnifiedMiningEngine with one internal worker, avoiding nested process pools. The parent waits for every partition, checks coverage and receipts, independently recomputes each reported candidate with the full-header SHA-256d verifier, chooses the lowest nonce, and runs the existing 640-bit audit on a winner.

### Replica policy

- replicas=1: throughput mode.
- replicas=2: both executions must agree exactly; disagreement fails closed.
- replicas=3: a strict 2-of-3 majority tolerates one dissenting worker result.

Logical attempts (unique nonce candidates) and physical attempts (including replicas) are recorded separately. Replication costs throughput: two replicas approximately double hash work; three approximately triple it. The operating system schedules processes; this does not guarantee distinct physical cores or independent hardware.

An optional measured-power provider and ceiling enable fresh preflight admission. Without them, the receipt states thermal_control_scope=not_configured. Even with them, this is not continuous in-run throttling.

An optional append-only ledger receives one aggregate receipt only after partition consensus, parent candidate verification, and SHA-256d audit. Worker failure or disagreement fails closed.

Example API shape (use a real canonical header and chain target supplied by an authorized adapter):

    coordinator = MultiEngineMiningCoordinator(engine_count=4, replicas=3, max_processes=8)
    receipt = coordinator.mine_sha256d(header=canonical_header, target=chain_target,
                                        start_nonce=0, max_attempts=100_000)

## Numerical solver guard

src/physics/numeric_guard.py supplies finite-state validation and cycle-boundary observation. It is deliberately separate from consensus hashing: physical-model diagnostics must not alter a mining preimage, nonce schedule, target, or verifier.

Configure cycle_length=400 and reset_phase=1 to observe a reset logged at the first computation after a completed 400-step cycle (401, 801, ...). It detects NaN/Inf fields, non-monotonic counters, reset-count changes outside the expected boundary, and large finite Reynolds jumps relative to a rolling median.

Non-finite state is RED and must be quarantined before the caller commits the next solver state. Unexpected reset transitions are RED. A finite but anomalous Reynolds jump is YELLOW. The monitor does not reset or repair solver state. Call require_finite_state immediately before state commit and NumericCycleMonitor.observe at recorded checkpoints.

The supplied log shows H, L, and F_helm as NaN at every printed checkpoint; Re is approximately 4.54 except for a large transient at 401 and 801, where the reset count increments. This is consistent with reset-boundary numerical instability or stale/invalid derived state. The log alone does not establish the cause or prove a physical hardware fault. The harmonic solver itself must be instrumented to find the first operation that creates a non-finite value.

## Hardware fault detection and mitigation

1. ECC RAM and ECC-capable GPU memory where supported; monitor corrected and uncorrected error counters.
2. Independently recompute accepted candidates using a separate reference path.
3. Use 2-of-3 replica agreement for high-assurance ranges; fail closed on no quorum.
4. Run periodic known-answer SHA-256 vectors and deterministic canary jobs.
5. Checkpoint completed nonce partitions with range, attempts, input fingerprint, revision, and receipt digest.
6. Monitor temperature, voltage, power, clocks, throttling and machine-check/RAS events; stop on sensor loss or uncorrected errors.
7. Use process isolation, bounded queues, watchdogs, timeouts and fail-closed recovery. Never silently skip a failed range.
8. Use distinct hosts/device families for stronger independence. Multiple processes on one CPU are not independent hardware.
9. Preserve append-only failure evidence and quarantine suspect workers until they pass self-tests.

These controls improve fault detection and recovery probability; they do not guarantee detection of every transient or systematic fault.
