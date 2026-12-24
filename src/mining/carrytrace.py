"""AE.AXS.CARRYTRACE affine-XOR inverse primitives.

This module is for reversible framing/metadata transforms only. It must not
rewrite Bitcoin headers, nonce bytes, SHA-256d preimages, targets, or consensus
serialization. A mining caller may use it to prove an auxiliary transform and
attach the returned receipt to provenance.
"""
from __future__ import annotations

from math import gcd
from typing import Any, Callable, Iterable

MASK32 = 0xFFFFFFFF
MOD32 = 1 << 32


def inverse32(a: int) -> int:
    a &= MASK32
    if gcd(a, MOD32) != 1:
        raise ValueError("No unique modular inverse: multiplier must be odd")
    return pow(a, -1, MOD32)


def synthesize_affine_xor_inverse(
    a: int, b: int, k: int
) -> tuple[Callable[[int], int], Callable[[int], int]]:
    """Synthesize F and exact F^-1 for F(x)=((a*x+b) mod 2^32) XOR k."""
    a &= MASK32
    b &= MASK32
    k &= MASK32
    a_inv = inverse32(a)

    def forward(x: int) -> int:
        x = int(x) & MASK32
        return (((x * a) + b) & MASK32) ^ k

    def inverse(y: int) -> int:
        y = int(y) & MASK32
        unmasked = (y ^ k) & MASK32
        return ((unmasked - b) * a_inv) & MASK32

    return forward, inverse


def verify_inverse(
    forward: Callable[[int], int],
    inverse: Callable[[int], int],
    samples: Iterable[int],
) -> dict[str, Any]:
    """Return normalized uint32 round-trip records and an aggregate result."""
    results = []
    for value in samples:
        original = int(value) & MASK32
        transformed = forward(original)
        recovered = inverse(transformed)
        results.append({
            "original": original,
            "transformed": transformed,
            "recovered": recovered,
            "verified": recovered == original,
        })
    return {"passed": bool(results) and all(r["verified"] for r in results),
            "samples": results}


def admit_inverse(
    *, B: bool, P: bool, D: bool, V: bool, evidence: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Apply the four-gate inverse admission rule with strict boolean inputs."""
    gates = {"B": B, "P": P, "D": D, "V": V}
    if any(type(value) is not bool for value in gates.values()):
        raise TypeError("B, P, D, and V must be explicit booleans")
    admitted = B and P and D and V
    status = ("ADMITTED" if admitted else
              "REJECTED_NON_BIJECTIVE" if not B else "HOLD_INCOMPLETE_PROOF")
    return {
        "rule": "ADMIT(F^-1)=B AND P AND D AND V",
        **gates,
        "admitted": admitted,
        "status": status,
        "evidence": evidence or {},
    }


def admit_affine_xor(
    a: int, b: int, k: int, samples: Iterable[int]
) -> tuple[Callable[[int], int], Callable[[int], int], dict[str, Any]]:
    """Synthesize, verify, and produce an admission receipt for affine-XOR."""
    normalized = {"a": int(a) & MASK32, "b": int(b) & MASK32, "k": int(k) & MASK32}
    forward, inverse = synthesize_affine_xor_inverse(**normalized)
    verification = verify_inverse(forward, inverse, samples)
    admission = admit_inverse(
        B=bool(normalized["a"] & 1),
        P=True,
        D=True,
        V=verification["passed"],
        evidence={
            "operation": "AFFINE_XOR",
            "domain": "Z/(2^32)Z",
            "parameters": normalized,
            "inverse_multiplier": inverse32(normalized["a"]),
            "operation_order": ["xor_mask_inverse", "subtract_b", "multiply_a_inverse"],
            "verification": verification,
        },
    )
    return forward, inverse, admission
