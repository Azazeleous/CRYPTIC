"""Linear single-degree-of-freedom torsional oscillator utilities.

Model: I * theta_ddot + c * theta_dot + kappa * theta = torque(t).
Units: I [kg m^2], c [N m s/rad], kappa [N m/rad].
"""
from __future__ import annotations
import math
from typing import Literal

DampingRegime = Literal["underdamped", "critically_damped", "overdamped"]

def _positive(name: str, value: float) -> float:
    value = float(value)
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be finite and greater than zero")
    return value

def _nonnegative(name: str, value: float) -> float:
    value = float(value)
    if not math.isfinite(value) or value < 0:
        raise ValueError(f"{name} must be finite and non-negative")
    return value

def critical_damping_coefficient(kappa: float, inertia: float) -> float:
    """Return c_crit = 2 sqrt(kappa I), in N m s/rad."""
    return 2.0 * math.sqrt(_positive("kappa", kappa) * _positive("inertia", inertia))

def damping_ratio(c: float, kappa: float, inertia: float) -> float:
    """Return dimensionless zeta = c / (2 sqrt(kappa I))."""
    return _nonnegative("c", c) / critical_damping_coefficient(kappa, inertia)

def damping_regime(c: float, kappa: float, inertia: float, *, tolerance: float = 1e-9) -> DampingRegime:
    """Classify damping with a relative/absolute tolerance around zeta=1."""
    tol = _nonnegative("tolerance", tolerance)
    zeta = damping_ratio(c, kappa, inertia)
    if math.isclose(zeta, 1.0, rel_tol=tol, abs_tol=tol):
        return "critically_damped"
    return "underdamped" if zeta < 1.0 else "overdamped"

def undamped_natural_frequency(kappa: float, inertia: float) -> float:
    """Return omega_n = sqrt(kappa/I), in rad/s."""
    return math.sqrt(_positive("kappa", kappa) / _positive("inertia", inertia))

def damped_natural_frequency(c: float, kappa: float, inertia: float) -> float:
    """Return omega_d for underdamped systems; reject zeta >= 1."""
    zeta = damping_ratio(c, kappa, inertia)
    if zeta >= 1.0:
        raise ValueError("damped oscillation frequency exists only for zeta < 1")
    return undamped_natural_frequency(kappa, inertia) * math.sqrt(1.0 - zeta*zeta)
