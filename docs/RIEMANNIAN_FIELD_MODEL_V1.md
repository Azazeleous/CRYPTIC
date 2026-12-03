# CRYPTIC Riemannian Field Model v1

## Scope

This is a standard-library numerical reference model for a three-dimensional positive-definite Riemannian metric, geodesics, exponential maps, scalar fields, Laplace–Beltrami operators, an elliptic field-equation residual, and deterministic multi-resolution spatial hashing.

It is not a Lorentzian spacetime solver, a quantum computer, a trained NeRF, or an Instant-NGP implementation. Quaternion/Clifford rotations remain a separate orientation layer and do not define the metric tensor.

## Geometry

A Riemannian metric is a symmetric positive-definite matrix field (g_{ij}(x)). The implementation validates positive definiteness using Sylvester's criterion.

The Christoffel symbols are computed from central finite differences:

[
\Gamma^k_{ij}=\frac12 g^{k\ell}
(\partial_i g_{\ell j}+\partial_j g_{\ell i}-\partial_\ell g_{ij}).
]

Geodesics satisfy:

[
\frac{d^2x^k}{ds^2}+\Gamma^k_{ij}
\frac{dx^i}{ds}\frac{dx^j}{ds}=0.
]

The Riemannian exponential map is the geodesic endpoint:

[
\operatorname{Exp}_p(v)=\gamma_{p,v}(1).
]

It is integrated with bounded fixed-step RK4. The logarithm map supplied here is explicitly Euclidean-only; no general curved-manifold inverse is claimed.

## Continuous scalar field

The reference field is:

[
\phi(x,y,z,t)=a\,e^{-(x^2+y^2)}\sin(zt),
]

where (a) is the tunable exponential scalar. The module provides the analytic first derivatives.

## Riemannian field equation

For a positive-definite spatial metric, the Laplace–Beltrami operator is:

[
\Delta_g\phi=
\frac{1}{\sqrt{|g|}}
\partial_i\left(\sqrt{|g|}g^{ij}\partial_j\phi\right).
]

The measured residual is:

[
R=\Delta_g\phi-V'(\phi)-J.
]

This is an elliptic Riemannian field equation. A Lorentzian wave operator (Box_g) requires a separate indefinite-signature metric and must not be conflated with this implementation.

## Deterministic multi-resolution hash grid

The hash-grid module maps coordinates to integer cells at caller-selected resolutions and hashes the packed seed/resolution/cell tuple with BLAKE2b. It avoids Python's process-randomized `hash()`. This is a deterministic spatial index, not a learned feature table.

## Validation

Run:

```bash
python -m unittest tests.test_riemannian_field -v
```

The tests cover metric validity, inverse, flat Christoffel symbols, exponential/logarithm round-trip in Euclidean space, analytic field derivatives, Euclidean Laplacian reduction, field residual, and deterministic multi-resolution hashing.

## Limits

- Three dimensions only.
- Metric derivatives use finite differences; accuracy depends on step size and metric smoothness.
- RK4 integration uses a bounded fixed step count; no adaptive error estimator is included.
- General (operatorname{Log}_p(q)), curvature tensors, parallel transport, and Lorentzian dynamics are not implemented.
- The hash grid provides deterministic coordinate hashing only; neural feature interpolation/training is a separate layer.
