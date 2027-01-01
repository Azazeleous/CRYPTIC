import unittest
from src.geometry.sparse import sparsify_christoffel

class SparseChristoffelTests(unittest.TestCase):
    def test_flat_tensor_collapses_to_empty(self):
        gamma = [[[0.0, 0.0], [0.0, 0.0]] for _ in range(2)]
        result = sparsify_christoffel(gamma)
        self.assertEqual(result["entries"], ())
        self.assertEqual(result["max_reconstruction_error"], 0.0)
    def test_lower_index_symmetry_reconstructs(self):
        gamma = [[[0.0, 1.0], [1.0, 0.0]] for _ in range(2)]
        result = sparsify_christoffel(gamma)
        self.assertEqual(result["reconstructed"], tuple(tuple(tuple(row) for row in plane) for plane in gamma))
    def test_small_values_are_omitted_with_error_receipt(self):
        gamma = [[[0.0, 1e-12], [1e-12, 0.0]] for _ in range(2)]
        result = sparsify_christoffel(gamma, tolerance=1e-10)
        self.assertFalse(result["exact_zero_claim"])
        self.assertAlmostEqual(result["max_reconstruction_error"], 1e-12)
    def test_nonfinite_values_rejected(self):
        with self.assertRaises(ValueError):
            sparsify_christoffel([[[float("nan")]]])

if __name__ == "__main__":
    unittest.main()
