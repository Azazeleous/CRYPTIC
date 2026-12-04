"""Kronecker-Weyl phase coordinates for reproducible experiment scheduling.

This is a deterministic coordinate generator, not a random source, clock,
cryptographic primitive, authentication mechanism, or proof of coverage.
"""
from __future__ import annotations
from dataclasses import dataclass
import math

_DEFAULT_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)


def prime_basis(dimensions: int = 12) -> tuple[int, ...]:
    if not isinstance(dimensions, int) or isinstance(dimensions, bool) or not 1 <= dimensions <= len(_DEFAULT_PRIMES):
        raise ValueError("dimensions_out_of_bounds")
    return _DEFAULT_PRIMES[:dimensions]


@dataclass(frozen=True)
class PhaseCoordinate:
    protocol: str
    t: float
    primes: tuple[int, ...]
    omega: tuple[float, ...]
    theta: tuple[float, ...]
    wrapped: tuple[float, ...]


class KWPhaseOracle:
    protocol = "KW-ORACLE/1"

    def __init__(self, dimensions: int = 12, initial_phase: tuple[float, ...] | None = None):
        self.primes = prime_basis(dimensions)
        self.omega = tuple(math.sqrt(p) for p in self.primes)
        phase = initial_phase or (0.0,) * dimensions
        if len(phase) != dimensions or not all(math.isfinite(float(x)) for x in phase):
            raise ValueError("initial_phase_invalid")
        self.initial_phase = tuple(float(x) for x in phase)

    def at(self, t: float) -> PhaseCoordinate:
        t = float(t)
        if not math.isfinite(t):
            raise ValueError("time_coordinate_must_be_finite")
        theta = tuple(phi + t * w for phi, w in zip(self.initial_phase, self.omega))
        tau = 2.0 * math.pi
        wrapped = tuple(x % tau for x in theta)
        return PhaseCoordinate(self.protocol, t, self.primes, self.omega, theta, wrapped)
