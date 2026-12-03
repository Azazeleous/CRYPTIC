"""Numerically explicit 3D Riemannian geometry and scalar-field operators.

This module uses the Python standard library only. Metric derivatives are
central finite differences; the exponential map integrates the geodesic ODE
with fixed-step RK4. The field equation implemented here is elliptic on a
positive-definite Riemannian metric, not a Lorentzian wave equation.
"""
from __future__ import annotations

import math
from typing import Callable, Sequence

Vector3 = tuple[float, float, float]
Matrix3 = tuple[tuple[float, float, float], tuple[float, float, float], tuple[float, float, float]]
MetricField = Callable[[Vector3], Sequence[Sequence[float]]]
ScalarField = Callable[[Vector3], float]


class GeometryError(ValueError):
    """Invalid point, metric, or numerical integration parameter."""


def _vector(value: Sequence[float], name: str = "vector") -> Vector3:
    if len(value) != 3:
        raise GeometryError(f"{name}_must_have_three_components")
    result = tuple(float(item) for item in value)
    if not all(math.isfinite(item) for item in result):
        raise GeometryError(f"{name}_must_be_finite")
    return result  # type: ignore[return-value]


def _determinant(matrix: Matrix3) -> float:
    a, b, c = matrix
    return (
        a[0] * (b[1] * c[2] - b[2] * c[1])
        - a[1] * (b[0] * c[2] - b[2] * c[0])
        + a[2] * (b[0] * c[1] - b[1] * c[0])
    )


def metric_tensor(metric: MetricField, point: Sequence[float], *, symmetry_tolerance: float = 1e-9) -> Matrix3:
    x = _vector(point, "point")
    raw = metric(x)
    if len(raw) != 3 or any(len(row) != 3 for row in raw):
        raise GeometryError("metric_must_be_3x3")
    g = tuple(tuple(float(value) for value in row) for row in raw)
    if not all(math.isfinite(value) for row in g for value in row):
        raise GeometryError("metric_must_be_finite")
    for i in range(3):
        for j in range(3):
            if abs(g[i][j] - g[j][i]) > symmetry_tolerance:
                raise GeometryError("metric_must_be_symmetric")
    matrix: Matrix3 = g  # type: ignore[assignment]
    # Sylvester's criterion for a symmetric positive-definite 3x3 metric.
    minor1 = matrix[0][0]
    minor2 = matrix[0][0] * matrix[1][1] - matrix[0][1] * matrix[1][0]
    det = _determinant(matrix)
    if minor1 <= 0 or minor2 <= 0 or det <= 0:
        raise GeometryError("metric_must_be_positive_definite")
    return matrix


def metric_determinant(metric: MetricField, point: Sequence[float]) -> float:
    return _determinant(metric_tensor(metric, point))


def metric_inverse(metric: MetricField, point: Sequence[float]) -> Matrix3:
    g = metric_tensor(metric, point)
    det = _determinant(g)
    a, b, c = g
    cofactors = (
        (b[1] * c[2] - b[2] * c[1], b[2] * c[0] - b[0] * c[2], b[0] * c[1] - b[1] * c[0]),
        (a[2] * c[1] - a[1] * c[2], a[0] * c[2] - a[2] * c[0], a[1] * c[0] - a[0] * c[1]),
        (a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]),
    )
    return tuple(tuple(value / det for value in row) for row in cofactors)  # type: ignore[return-value]


def christoffel_symbols(
    metric: MetricField,
    point: Sequence[float],
    *,
    step: float = 1e-5,
) -> tuple[tuple[tuple[float, float, float], ...], ...]:
    x = _vector(point, "point")
    if not math.isfinite(step) or step <= 0:
        raise GeometryError("finite_difference_step_must_be_positive")
    g_inv = metric_inverse(metric, x)
    derivatives = [[[0.0 for _ in range(3)] for _ in range(3)] for _ in range(3)]
    for coordinate in range(3):
        plus = list(x)
        minus = list(x)
        plus[coordinate] += step
        minus[coordinate] -= step
        g_plus = metric_tensor(metric, plus)
        g_minus = metric_tensor(metric, minus)
        for i in range(3):
            for j in range(3):
                derivatives[coordinate][i][j] = (g_plus[i][j] - g_minus[i][j]) / (2.0 * step)

    gamma = [[[0.0 for _ in range(3)] for _ in range(3)] for _ in range(3)]
    for k in range(3):
        for i in range(3):
            for j in range(3):
                gamma[k][i][j] = 0.5 * sum(
                    g_inv[k][ell] * (
                        derivatives[i][ell][j]
                        + derivatives[j][ell][i]
                        - derivatives[ell][i][j]
                    )
                    for ell in range(3)
                )
    return tuple(tuple(tuple(row) for row in plane) for plane in gamma)


def _geodesic_rhs(metric: MetricField, state: tuple[float, ...]) -> tuple[float, ...]:
    point = _vector(state[:3], "geodesic_point")
    velocity = _vector(state[3:], "geodesic_velocity")
    gamma = christoffel_symbols(metric, point)
    acceleration = tuple(
        -sum(gamma[k][i][j] * velocity[i] * velocity[j] for i in range(3) for j in range(3))
        for k in range(3)
    )
    return velocity + acceleration


def _add_scaled(state: tuple[float, ...], derivative: tuple[float, ...], scale: float) -> tuple[float, ...]:
    return tuple(a + scale * b for a, b in zip(state, derivative))


def exp_map(
    metric: MetricField,
    base_point: Sequence[float],
    tangent_vector: Sequence[float],
    *,
    steps: int = 128,
) -> Vector3:
    """Compute Exp_p(v) by integrating the geodesic on affine interval [0,1]."""
    point = _vector(base_point, "base_point")
    velocity = _vector(tangent_vector, "tangent_vector")
    if isinstance(steps, bool) or not isinstance(steps, int) or not 1 <= steps <= 10000:
        raise GeometryError("steps_out_of_bounds")
    metric_tensor(metric, point)
    state = point + velocity
    dt = 1.0 / steps
    for _ in range(steps):
        k1 = _geodesic_rhs(metric, state)
        k2 = _geodesic_rhs(metric, _add_scaled(state, k1, dt / 2.0))
        k3 = _geodesic_rhs(metric, _add_scaled(state, k2, dt / 2.0))
        k4 = _geodesic_rhs(metric, _add_scaled(state, k3, dt))
        state = tuple(
            value + (dt / 6.0) * (a + 2.0 * b + 2.0 * c + d)
            for value, a, b, c, d in zip(state, k1, k2, k3, k4)
        )
        _vector(state[:3], "geodesic_point")
        _vector(state[3:], "geodesic_velocity")
    return _vector(state[:3], "exponential_map_result")


def log_map_euclidean(base_point: Sequence[float], target_point: Sequence[float]) -> Vector3:
    """Exact Log_p(q) for Euclidean space; not a general curved-manifold solver."""
    p = _vector(base_point, "base_point")
    q = _vector(target_point, "target_point")
    return tuple(q[i] - p[i] for i in range(3))  # type: ignore[return-value]


def gaussian_sine_field(
    point: Sequence[float],
    time_value: float,
    *,
    exp_scalar: float = 1.0,
) -> float:
    x, y, z = _vector(point, "point")
    if not math.isfinite(time_value) or not math.isfinite(exp_scalar):
        raise GeometryError("field_parameters_must_be_finite")
    return exp_scalar * math.exp(-(x * x + y * y)) * math.sin(z * time_value)


def gaussian_sine_gradient(
    point: Sequence[float],
    time_value: float,
    *,
    exp_scalar: float = 1.0,
) -> tuple[float, float, float, float]:
    x, y, z = _vector(point, "point")
    if not math.isfinite(time_value) or not math.isfinite(exp_scalar):
        raise GeometryError("field_parameters_must_be_finite")
    envelope = exp_scalar * math.exp(-(x * x + y * y))
    wave = math.sin(z * time_value)
    cross = math.cos(z * time_value)
    return (
        -2.0 * x * envelope * wave,
        -2.0 * y * envelope * wave,
        envelope * time_value * cross,
        envelope * z * cross,
    )


def _gradient(field: ScalarField, point: Vector3, step: float) -> Vector3:
    values = []
    for axis in range(3):
        plus = list(point)
        minus = list(point)
        plus[axis] += step
        minus[axis] -= step
        values.append((float(field(_vector(plus))) - float(field(_vector(minus)))) / (2.0 * step))
    if not all(math.isfinite(value) for value in values):
        raise GeometryError("field_gradient_must_be_finite")
    return tuple(values)  # type: ignore[return-value]


def laplace_beltrami(
    metric: MetricField,
    field: ScalarField,
    point: Sequence[float],
    *,
    step: float = 1e-4,
) -> float:
    """Finite-difference Δ_g f = |g|^-1/2 ∂i(sqrt(|g|) g^ij ∂j f)."""
    x = _vector(point, "point")
    if not math.isfinite(step) or step <= 0:
        raise GeometryError("finite_difference_step_must_be_positive")

    def flux(at: Vector3) -> Vector3:
        inverse = metric_inverse(metric, at)
        root_det = math.sqrt(metric_determinant(metric, at))
        grad = _gradient(field, at, step)
        return tuple(
            root_det * sum(inverse[i][j] * grad[j] for j in range(3))
            for i in range(3)
        )  # type: ignore[return-value]

    divergence = 0.0
    for axis in range(3):
        plus = list(x)
        minus = list(x)
        plus[axis] += step
        minus[axis] -= step
        divergence += (flux(_vector(plus))[axis] - flux(_vector(minus))[axis]) / (2.0 * step)
    return divergence / math.sqrt(metric_determinant(metric, x))


def riemannian_field_residual(
    metric: MetricField,
    field: ScalarField,
    point: Sequence[float],
    *,
    potential_derivative: Callable[[float], float] = lambda _value: 0.0,
    source: float = 0.0,
    step: float = 1e-4,
) -> float:
    """Residual of the elliptic equation Δ_g φ - V'(φ) = J."""
    x = _vector(point, "point")
    value = float(field(x))
    if not math.isfinite(value) or not math.isfinite(source):
        raise GeometryError("field_equation_values_must_be_finite")
    residual = laplace_beltrami(metric, field, x, step=step) - float(potential_derivative(value)) - source
    if not math.isfinite(residual):
        raise GeometryError("field_equation_residual_must_be_finite")
    return residual


def euclidean_metric(_point: Sequence[float]) -> Matrix3:
    return ((1.0, 0.0, 0.0), (0.0, 1.0, 0.0), (0.0, 0.0, 1.0))


def constant_diagonal_metric(
    x_scale: float = 1.0,
    y_scale: float = 1.0,
    z_scale: float = 1.0,
) -> MetricField:
    scales = (float(x_scale), float(y_scale), float(z_scale))
    if not all(math.isfinite(value) and value > 0 for value in scales):
        raise GeometryError("diagonal_metric_scales_must_be_positive")
    return lambda _point: (
        (scales[0], 0.0, 0.0),
        (0.0, scales[1], 0.0),
        (0.0, 0.0, scales[2]),
    )
