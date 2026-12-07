# CRYPTIC Preset Algorithm Hot-Swapping and Solver Cards

## Placement

This package lives in `presets/algorithm_hot_swap/`. It is additive to the
Bitcoin Core solo-mining package. It does not modify the Bitcoin header,
nonce scanner, RPC client, or consensus path.

## Included presets

- `dhtx-set-v1`: D/H/T/X set algebra, λ parity labels, coordinate transforms,
  and dual-block Cartesian pairing.
- `tetris-sheet-v1`: deterministic row/column addressing plus four-quadrant sheet addressing.
- `rubik-4x4x4-v1`: deterministic 4×4×4 lattice addressing and quarter-turn
  coordinate views.
- `wilson-closure-v1`: computes the angle associated with a supplied real
  trace using Tr(W(C)) = 2 cos(Delta_phi_geo).

The supplied equation list contains states 1, 2, 3, 4, 6, 7, 8, and 9.
Equation 5 is absent in the supplied source and remains explicitly missing.
No equation is fabricated to fill the gap.

## Security and hot swapping

Preset selection is an allow-listed registry operation. There are no dynamic
imports, `eval`, arbitrary Python execution, or execution of OCR-derived code.
The expression evaluator accepts only a small AST grammar. The OCR token
normalizer does not rewrite `^` into intersection: in set mode, `^` is
symmetric difference, preserving its distinct meaning.

A solver card is a UI-neutral JSON payload for an AI card renderer. It reports
that computed output still requires independent verification. It does not
grant wallet, shell, RPC, or mining authority.

## Wilson closure boundary

The trace-to-angle calculation is a numerical helper, not a proof that an
arbitrary trajectory is gauge invariant. Gauge invariance requires the actual
representation, connection, path ordering, boundary conditions, and
transformation law to be specified and tested. The card labels this boundary
explicitly rather than promoting a trace identity into a proof.

## Dynamic LaTeX

`render_dynamic_latex` accepts already-computed holonomy, stride offsets, and
S¹ samples. It escapes inserted text and generates a TikZ/PGFPlots document.
It does not invoke a TeX engine or execute generated LaTeX.

## Dual-sided stride framing

Binary layout:

- Marker: `E2 80 8D` (ZWJ)
- Head: `Magic:u16be | Stride:u16be`
- Payload: exactly `Stride` bytes
- Tail: `Stride:u16be | CRC16-CCITT:u16be`

The current implementation uses payload length as the 16-bit stride field.
A complete frame requires matching head/tail stride and valid CRC16. If the
tail is clipped but the head survives, the payload can be recovered but is
marked `RECOVERED_UNVERIFIED_MISSING_TAIL`. If the prefix is clipped, a caller
that has isolated a candidate payload plus tail can validate the stride and
CRC with `recover_suffix_only`. The function does not claim arbitrary
stream resynchronization or recovery from unknown byte loss.

CRC16 is an error-detection checksum, not a cryptographic authenticity proof.
Use the repository's cryptographic receipt/signature mechanisms when
authenticity and provenance are required.

## Tetris and Rubik layouts

These are address projections and visualization presets. They do not change
SHA-256d, reverse a hash, predict a nonce, or accelerate Bitcoin proof of work.
The 64-lane identity remains stable while the view changes.

## Run tests

From the repository root:

```sh
python -m unittest tests.presets.test_math_ocr_solver -v
python -m presets.algorithm_hot_swap.math_ocr_solver --preset rubik-4x4x4-v1 --index 63
python -m presets.algorithm_hot_swap.math_ocr_solver --preset tetris-sheet-v1 --index 1024
python -m presets.algorithm_hot_swap.math_ocr_solver --preset dhtx-set-v1 --y 8 --y-a 2
python -m presets.algorithm_hot_swap.math_ocr_solver --preset wilson-closure-v1 --trace 1.25
```
