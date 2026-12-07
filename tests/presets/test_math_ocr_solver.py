import unittest

from presets.algorithm_hot_swap.math_ocr_solver import (
    MathOCRResolver, PresetError, PresetRegistry, build_solver_card, run_solver_preset,
    decode_stride_frame, encode_stride_frame, recover_suffix_only,
    quadrant_address, rubik_address, rotate_cube_coordinate, tetris_address,
    wilson_closure_from_trace,
)


class PresetSolverTests(unittest.TestCase):
    def setUp(self):
        self.env = {
            "D": {1, 2}, "D_a": {2, 3},
            "H": {2, 4}, "H_a": {1, 4},
            "T": {1, 3}, "T_a": {3, 4}, "T_2": {1, 2, 3},
            "X": {3, 4}, "X_a": {1, 2},
        }

    def test_set_algebra_and_cartesian_product(self):
        engine = MathOCRResolver()
        self.assertEqual(engine.evaluate_set_expression("D | H", self.env), {1, 2, 4})
        self.assertEqual(engine.evaluate_set_expression("D & H", self.env), {2})
        self.assertEqual(engine.evaluate_set_expression("D * H", self.env),
                         {(1, 2), (1, 4), (2, 2), (2, 4)})
        self.assertEqual(engine.evaluate_set_expression("D ^ H", self.env), {1, 4})

    def test_eval_and_calls_are_rejected(self):
        engine = MathOCRResolver()
        with self.assertRaises(PresetError):
            engine.evaluate_set_expression("__import__('os').system('id')", self.env)

    def test_coordinate_parser(self):
        engine = MathOCRResolver()
        self.assertEqual(engine.evaluate_coordinates("(y, y_a)", 8, 2), (8, 2))
        self.assertEqual(engine.evaluate_coordinates("(y >> y_a)", 8, 2), 2)
        with self.assertRaises(PresetError):
            engine.evaluate_coordinates("__import__('os')", 8, 2)

    def test_source_equation_gap_is_preserved(self):
        self.assertIn("λ = 1", MathOCRResolver().normalize_ocr_text("入 = 1"))
        result = MathOCRResolver().run_pipeline("FIRST POSSIBILITY", self.env, 8, 2)
        self.assertEqual(result["missing_equation_numbers"], [5])
        self.assertEqual(result["status"], "PARTIAL_SOURCE_EQUATION_SET")

    def test_tetris_and_rubik_addresses(self):
        self.assertEqual(tetris_address(17), (2, 1))
        self.assertEqual(quadrant_address(11, 4), (0, 2, 3))
        self.assertEqual(quadrant_address(16, 4), (1, 0, 0))
        self.assertEqual(rubik_address(63), (3, 3, 3))
        self.assertEqual(rotate_cube_coordinate((0, 0, 0), 4), (3, 0, 0))

    def test_wilson_trace_angle(self):
        result = wilson_closure_from_trace(0.0)
        self.assertAlmostEqual(result["geometric_phase_radians"], 1.57079632679)
        self.assertEqual(result["gauge_invariance"], "NOT_ESTABLISHED_BY_TRACE_ALONE")

    def test_frame_round_trip_and_truncated_prefix(self):
        payload = b"cryptic-proof-record"
        frame = encode_stride_frame(payload)
        self.assertEqual(decode_stride_frame(frame)["payload"], payload)
        self.assertEqual(decode_stride_frame(frame[:-4])["integrity"],
                         "RECOVERED_UNVERIFIED_MISSING_TAIL")

    def test_suffix_only_recovery(self):
        payload = b"suffix-recovery"
        frame = encode_stride_frame(payload)
        recovered = recover_suffix_only(frame[7:])
        self.assertEqual(recovered["payload"], payload)
        self.assertEqual(recovered["integrity"], "VERIFIED_CRC16_PREFIX_MISSING")

    def test_preset_hot_swap_and_ai_card(self):
        registry = PresetRegistry()
        self.assertEqual(registry.select("rubik-4x4x4-v1").layout, "rubik-4x4x4")
        card = build_solver_card("dhtx-set-v1", "0123456789abcdef", {"states": 8})
        self.assertEqual(card["schema"], "CRYPTIC-SOLVER-CARD/1")
        quick_card = run_solver_preset("rubik-4x4x4-v1", index=63)
        self.assertEqual(quick_card["result"]["coordinate"], (3, 3, 3))
        sheet_card = run_solver_preset("tetris-sheet-v1", index=16)
        self.assertEqual(sheet_card["result"]["quadrant_address"], (0, 0, 16))
        with self.assertRaises(PresetError):
            registry.select("untrusted-python-module")


if __name__ == "__main__":
    unittest.main()
