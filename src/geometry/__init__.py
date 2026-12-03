"""Riemannian geometry and deterministic spatial hash-grid primitives."""

from .riemannian import (
    GeometryError,
    christoffel_symbols,
    constant_diagonal_metric,
    euclidean_metric,
    exp_map,
    gaussian_sine_field,
    gaussian_sine_gradient,
    laplace_beltrami,
    log_map_euclidean,
    metric_determinant,
    metric_inverse,
    metric_tensor,
    riemannian_field_residual,
)
from .hash_grid import (
    HashGridError,
    HashGridLevel,
    cell_coordinates,
    hash_cell,
    multi_resolution_hash,
)

__all__ = [
    "GeometryError",
    "christoffel_symbols",
    "constant_diagonal_metric",
    "euclidean_metric",
    "exp_map",
    "gaussian_sine_field",
    "gaussian_sine_gradient",
    "laplace_beltrami",
    "log_map_euclidean",
    "metric_determinant",
    "metric_inverse",
    "metric_tensor",
    "riemannian_field_residual",
    "HashGridError",
    "HashGridLevel",
    "cell_coordinates",
    "hash_cell",
    "multi_resolution_hash",
]
