# CRYPTIC Rotational Dynamics — v1.0.0

**Status:** additive mathematical capability; production promotion requires passing repository CI.

## Canonical model

For a linear single-degree-of-freedom torsional oscillator:

\[
I\ddot{\theta}+c\dot{\theta}+\kappa\theta=\tau(t)
\]

The dimensionless damping ratio is:

\[
\zeta=\frac{c}{2\sqrt{\kappa I}}=\frac{c}{c_{\mathrm{crit}}},
\qquad c_{\mathrm{crit}}=2\sqrt{\kappa I}
\]

- c: rotational viscous damping [N·m·s/rad]
- kappa: torsional stiffness [N·m/rad]
- I: moment of inertia [kg·m²]
- zeta: dimensionless damping ratio

## Regimes

- 0 <= zeta < 1: underdamped; oscillatory decay.
- zeta = 1: critically damped; fastest non-oscillatory return in the ideal linear model.
- zeta > 1: overdamped; non-oscillatory return.

A numerical tolerance is used around one for floating-point classification. Non-finite inputs, non-positive inertia/stiffness, and negative damping are rejected.

## Source-of-truth implementation

- src/physics/rotational_dynamics.py
  - critical_damping_coefficient(kappa, inertia)
  - damping_ratio(c, kappa, inertia)
  - damping_regime(c, kappa, inertia)
  - undamped_natural_frequency(kappa, inertia)
  - damped_natural_frequency(c, kappa, inertia)
- tests/test_rotational_dynamics.py

## Integration map

| Consumer | Intended use | Boundary |
|---|---|---|
| Riemannian / geometry | Couple a time-domain oscillator to a declared field or trajectory | Geometry alone does not imply physical damping |
| Dashboard / telemetry | Display c, c_crit, zeta and regime with units | Computed model output is not observed hardware telemetry |
| ADAM admission | Validate model inputs and attach model/version provenance | Damping regime is not an authorization decision |
| Simulation / control adapters | Supply dimensionally checked oscillator parameters | No actuator or hardware control is enabled |
| Mining / asset discovery | No direct physical-dynamics dependency | Do not inject this equation into unrelated discovery logic |

## Validation boundary

Tests cover the critical point, all three regimes, natural-frequency calculations, and invalid inputs. CI must execute them before promotion. A model result is not a physical measurement; sensor calibration and model identification remain separate evidence requirements.
