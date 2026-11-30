# CRYPTIC Reversible ARX State Transform
**[SS][TDOC-META-WRAPPER-V13-§-REVERSIBLE-ARX-STATE]**  
**Module:** mining.barrel_roll  
**Status:** Implemented in finalization review branch; CI verification pending.

## Purpose

Provide an exactly invertible 256-bit state transformation for reversible diagnostics, state reconstruction, and receipt auditing. The transform operates on eight unsigned 32-bit registers. It does not modify any consensus proof-of-work preimage.

## 1. Pairwise ARX round

All arithmetic is modulo \(2^{32}\). Let \(a,b\) be 32-bit words.

Forward:

\[
\begin{aligned}
a_1 &= (a+b)\bmod 2^{32}\\
b_1 &= \operatorname{ROTL}_{32}(b\oplus a_1,7)\\
a_2 &= (a_1+b_1)\bmod 2^{32}\\
b_2 &= \operatorname{ROTL}_{32}(b_1\oplus a_2,12)
\end{aligned}
\]

The output is \((a_2,b_2)\).

Exact inverse:

\[
\begin{aligned}
b_1 &= \operatorname{ROTR}_{32}(b_2,12)\oplus a_2\\
a_1 &= (a_2-b_1)\bmod 2^{32}\\
b &= \operatorname{ROTR}_{32}(b_1,7)\oplus a_1\\
a &= (a_1-b)\bmod 2^{32}
\end{aligned}
\]

Each operation is bijective over its fixed-width domain. The inverse does not need an initialization vector; it needs the transformed pair and the same fixed round definition.

## 2. Eight-register state diffusion

The state is:

\[
S=(x_0,x_1,\ldots,x_7),\qquad x_i\in\mathbb Z/2^{32}\mathbb Z
\]

Each round:
1. Applies the ARX pair transform to (x0,x1), (x2,x3), (x4,x5), and (x6,x7).
2. Rotates the resulting eight-register bank left by one register.

The inverse round:
1. Rotates the register bank right by one register.
2. Applies the exact inverse ARX pair transform to the four recovered pairs.

For a fixed non-negative round count r, the full transform F_r is bijective:

\[
F_r^{-1}(F_r(S))=S
\]

The implementation bounds r to 10,000 and validates every register as a non-Boolean uint32 value.

## 3. Implementation and tests

- Forward pair: arx_mix_pair
- Inverse pair: arx_unmix_pair
- Forward state: arx_mix_state
- Inverse state: arx_unmix_state
- Single-round functions: arx_state_round, arx_state_round_inverse
- Tests: tests/unit/test_reversible_arx.py

The test suite covers boundary words, a deterministic known-answer state, 100 seeded states over 0/1/2/7/32 rounds, register-shift inversion, invalid Boolean inputs, invalid state width, and the round-count limit.

## 4. Security and consensus boundary

This is a reversible state permutation, not a one-way cryptographic hash. Reversibility is the design property, not a cryptographic weakness or a substitute for collision resistance. It must not be used as:
- a SHA-256 or SHA-256d replacement;
- a Bitcoin or HCCGN consensus proof;
- a signature or authentication mechanism;
- a claim of hash-rate acceleration.

The separate src/ingestion/sha256_inverse.py module reverses an individual SHA-256 round only when the corresponding round constant and message-schedule word are known. Its schedule reversal requires the terminal 16 schedule words as a boundary condition. This does not provide an inverse from a digest alone.

The consensus hash inputs and target semantics in src/mining/sha256d.py, src/consensus/hccgn_work.py, and src/mining/unified_engine.py remain unchanged by this diagnostic transform.

## 5. Verification rule

For each test vector, preserve the original state, compute the forward transform, unfold the result with the inverse, and compare every word:

\[
\operatorname{Recovered}(S)=F_r^{-1}(F_r(S))=S
\]

A successful local round-trip test verifies the implementation for those vectors; it is not a formal cryptographic security proof.

---
The Architect / Nexus / Cryptic News LLC / Project: The Nexus Generation: GaiaSSoul / SERIES: The Nexus of Gaia / ID: 137451921129154222|040592|433855274
