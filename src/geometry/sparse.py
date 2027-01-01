"""Tolerance-audited sparse views of numerical Christoffel tensors.

A small floating-point value is not a symbolic proof of exact zero. The
returned report retains the tolerance and the original dense tensor.
"""
from __future__ import annotations
import math
from typing import Sequence


def sparsify_christoffel(gamma: Sequence[Sequence[Sequence[float]]], *, tolerance: float = 1e-10) -> dict:
    if not math.isfinite(tolerance) or tolerance < 0:
        raise ValueError("tolerance_must_be_finite_nonnegative")
    dense = tuple(tuple(tuple(float(v) for v in row) for row in plane) for plane in gamma)
    n = len(dense)
    if n == 0 or any(len(plane) != n or any(len(row) != n for row in plane) for plane in dense):
        raise ValueError("christoffel_tensor_must_be_cubic")
    if not all(math.isfinite(v) for plane in dense for row in plane for v in row):
        raise ValueError("christoffel_tensor_must_be_finite")
    # Levi-Civita lower-index symmetry permits storing i <= j only.
    entries = []
    omitted = []
    for k in range(n):
        for i in range(n):
            for j in range(i, n):
                value = dense[k][i][j]
                if abs(value) <= tolerance:
                    omitted.append((k, i, j, value))
                else:
                    entries.append((k, i, j, value))
    reconstructed = [[[0.0 for _ in range(n)] for _ in range(n)] for _ in range(n)]
    for k, i, j, value in entries:
        reconstructed[k][i][j] = value
        reconstructed[k][j][i] = value
    max_error = max(abs(dense[k][i][j] - reconstructed[k][i][j]) for k in range(n) for i in range(n) for j in range(n))
    return {
        "protocol": "CRYPTIC-SPARSE-CHRISTOFFEL/1",
        "tolerance": tolerance,
        "dense": dense,
        "entries": tuple(entries),
        "omitted": tuple(omitted),
        "reconstructed": tuple(tuple(tuple(row) for row in plane) for plane in reconstructed),
        "max_reconstruction_error": max_error,
        "exact_zero_claim": False,
        "symmetry_assumption": "Gamma^k_ij = Gamma^k_ji (torsion-free Levi-Civita connection)",
    }
