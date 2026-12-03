import math
import unittest

from src.geometry.riemannian import (
    GeometryError,
    christoffel_symbols,
    constant_diagonal_metric,
    euclidean_metric,
    exp_map,
    gaussian_sine_field,
    gaussian_sine_gradient,
    laplace_beltrami,
    log_map_euclidean,
    metric_inverse,
    metric_tensor,
    riemannian_field_residual,
)
from src.geometry.hash_grid import (
    HashGridError,
    cell_coordinates,
    hash_cell,
    multi_resolution_hash,
)


class RiemannianGeometryTests(unittest.TestCase):
    def test_euclidean_metric_is_positive_definite(self):
        self.assertEqual(metric_tensor(euclidean_metric, (0, 0, 0)), (
            (1.0, 0.0, 0.0), (0.0, 1.0, 0.0), (0.0, 0.0, 1.0)
        ))

    def test_indefinite_metric_is_rejected(self):
        with self.assertRaisesRegex(GeometryError, "positive_definite"):
            metric_tensor(lambda p: ((1, 0, 0), (0, -1, 0), (0, 0, 1)), (0, 0, 0))

    def test_metric_inverse(self):
        inverse = metric_inverse(constant_diagonal_metric(2, 4, 8), (0, 0, 0))
        self.assertAlmostEqual(inverse[0][0], 0.5)
        self.assertAlmostEqual(inverse[1][1], 0.25)
        self.assertAlmostEqual(inverse[2][2], 0.125)

    def test_euclidean_christoffel_symbols_vanish(self):
        gamma = christoffel_symbols(euclidean_metric, (0.2, -0.1, 0.4))
        self.assertTrue(all(abs(gamma[k][i][j]) < 1e-9 for k in range(3) for i in range(3) for j in range(3)))

    def test_exponential_map_matches_flat_geodesic(self):
        result = exp_map(euclidean_metric, (1, 2, 3), (0.5, -1, 2), steps=16)
        for actual, expected in zip(result, (1.5, 1.0, 5.0)):
            self.assertAlmostEqual(actual, expected, places=10)

    def test_log_map_euclidean_is_inverse_of_exp_map(self):
        p, q = (1.0, 2.0, 3.0), (2.5, 1.0, 5.0)
        tangent = log_map_euclidean(p, q)
        self.assertEqual(exp_map(euclidean_metric, p, tangent, steps=8), q)

    def test_gaussian_sine_field_and_gradient(self):
        point = (0.0, 0.0, 1.0)
        self.assertAlmostEqual(gaussian_sine_field(point, 0.0), 0.0)
        gradient = gaussian_sine_gradient(point, 0.0)
        self.assertAlmostEqual(gradient[3], 1.0)

    def test_laplace_beltrami_reduces_to_euclidean_laplacian(self):
        field = lambda p: p[0] ** 2 + p[1] ** 2 + p[2] ** 2
        value = laplace_beltrami(euclidean_metric, field, (0.2, -0.3, 0.4), step=1e-3)
        self.assertAlmostEqual(value, 6.0, places=4)

    def test_field_equation_residual_is_finite_and_measured(self):
        field = lambda p: p[0] ** 2 + p[1] ** 2 + p[2] ** 2
        residual = riemannian_field_residual(euclidean_metric, field, (0.2, 0.3, 0.4), source=1.0, step=1e-3)
        self.assertAlmostEqual(residual, 5.0, places=4)

    def test_invalid_step_is_rejected(self):
        with self.assertRaisesRegex(GeometryError, "steps_out_of_bounds"):
            exp_map(euclidean_metric, (0, 0, 0), (1, 0, 0), steps=0)


class MultiResolutionHashGridTests(unittest.TestCase):
    def test_hash_is_deterministic_and_resolution_specific(self):
        a = multi_resolution_hash((0.1, -0.2, 0.3), (4, 8, 16), seed=73)
        b = multi_resolution_hash((0.1, -0.2, 0.3), (4, 8, 16), seed=73)
        self.assertEqual(a, b)
        self.assertEqual(len({item.hash_hex for item in a}), 3)

    def test_negative_coordinates_are_supported(self):
        self.assertEqual(cell_coordinates((-1.0, -1.0, -1.0), 4), (0, 0, 0))
        self.assertEqual(cell_coordinates((0.0, 0.0, 0.0), 4), (2, 2, 2))

    def test_invalid_grid_parameters_fail_closed(self):
        with self.assertRaisesRegex(HashGridError, "resolution_out_of_bounds"):
            cell_coordinates((0, 0, 0), 0)
        with self.assertRaisesRegex(HashGridError, "seed_out_of_bounds"):
            hash_cell((0, 0, 0), 4, seed=-1)
        with self.assertRaisesRegex(HashGridError, "resolutions_must_be_unique"):
            multi_resolution_hash((0, 0, 0), (4, 4))


    def test_nonconstant_conformal_metric_has_connection_and_bent_geodesic(self):
        curvature = 0.45
        def metric(point):
            scale = math.exp(2.0 * curvature * math.exp(-sum(value * value for value in point)))
            return ((scale, 0.0, 0.0), (0.0, scale, 0.0), (0.0, 0.0, scale))
        gamma = christoffel_symbols(metric, (0.3, 0.2, 0.0))
        self.assertTrue(any(abs(gamma[k][i][j]) > 1e-5 for k in range(3) for i in range(3) for j in range(3)))
        endpoint = exp_map(metric, (0.3, 0.2, 0.0), (0.0, 0.8, 0.1), steps=256)
        self.assertTrue(all(math.isfinite(value) for value in endpoint))
        self.assertGreater(sum((endpoint[i] - ((0.3, 0.2, 0.0)[i] + (0.0, 0.8, 0.1)[i])) ** 2 for i in range(3)), 1e-8)

    def test_laplace_beltrami_constant_diagonal_metric(self):
        field = lambda p: p[0] ** 2 + p[1] ** 2 + p[2] ** 2
        metric = constant_diagonal_metric(2, 4, 8)
        value = laplace_beltrami(metric, field, (0.2, -0.3, 0.4), step=1e-3)
        self.assertAlmostEqual(value, 1.75, places=4)


if __name__ == "__main__":
    unittest.main()
