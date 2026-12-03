# CRYPTIC Pathing & Feature Integration — Riemannian Field Model

**Canonical implementation:** `src/geometry/riemannian.py`  
**Source:** https://github.com/Azazeleous/CRYPTIC/blob/enhancement/riemannian-field-core-v1-20261203/src/geometry/riemannian.py  
**Grid:** `src/geometry/hash_grid.py`  
**Contract:** `cryptic.riemannian-field-model.v1`

| Feature | Function / symbol | Path | Integration |
|---|---|---|---|
| Metric validation | `metric_tensor()` | `src/geometry/riemannian.py` | Symmetry and positive-definiteness checks |
| Metric algebra | `metric_determinant()`, `metric_inverse()` | same | Determinant and inverse metric |
| Connection | `christoffel_symbols()` | same | Finite-difference Christoffel symbols |
| Geodesic / exponential map | `exp_map()` | same | Bounded RK4 geodesic endpoint |
| Euclidean inverse map | `log_map_euclidean()` | same | Explicitly Euclidean-only logarithm |
| Continuous scalar field | `gaussian_sine_field()`, `gaussian_sine_gradient()` | same | Gaussian-sine field and analytic gradient |
| Field operator | `laplace_beltrami()` | same | Riemannian elliptic operator |
| Field equation | `riemannian_field_residual()` | same | Δgφ − V'(φ) − J residual |
| Deterministic spatial encoding | `cell_coordinates()`, `hash_cell()`, `multi_resolution_hash()` | `src/geometry/hash_grid.py` | Stable multi-resolution Blake2b hash grid |

## Consumer pathing

- Browser field visualization: https://github.com/machackabook/Cryptic/blob/enhancement/universal-mining-dashboard-v1-20261203/modules/geometry.js and `modules/geometry.html`.
- Operator module registration: https://github.com/machackabook/Cryptic/blob/enhancement/universal-mining-dashboard-v1-20261203/modules/manifest.extensions.json.
- Model configuration: `configs/riemannian-field-model-v1.json`.
- Tests: `tests/test_riemannian_field.py`.

## Mathematical boundary

The metric is positive-definite Riemannian. This is not a Lorentzian wave solver. General Log map, curvature tensor, parallel transport, trained NeRF, and Instant-NGP are declared unavailable in the configuration; do not route UI controls to them as implemented features. Quaternion/Clifford orientation remains a separate layer.