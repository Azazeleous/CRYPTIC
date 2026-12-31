import unittest

from src.mining.sha256d import scan_nonce_lanes, verify_candidate


class SHA256dLaneTests(unittest.TestCase):
    def test_64_lanes_cover_window_exactly_once(self):
        # All hashes qualify; max_candidates=1 still verifies the earliest
        # candidate after every lane has completed its assigned progression.
        header = bytes(range(80))
        result = scan_nonce_lanes(
            header, (1 << 256) - 1, 11, 111,
            lanes=64, workers=2, max_candidates=1,
        )
        self.assertEqual(result.attempts, 64)
        self.assertEqual(result.chunks_completed, 64)
        self.assertEqual(result.candidates[0].nonce, 11)
        self.assertTrue(verify_candidate(header, result.candidates[0]))

    def test_lane_schedule_handles_short_and_non_aligned_windows(self):
        header = bytes(reversed(range(80)))
        for start, stop, lanes in ((7, 8, 64), (9, 74, 64), (100, 229, 32)):
            result = scan_nonce_lanes(
                header, (1 << 256) - 1, start, stop,
                lanes=lanes, workers=1, max_candidates=1,
            )
            self.assertEqual(result.attempts, stop - start)
            self.assertEqual(result.candidates[0].nonce, start)

    def test_optimized_lane_hash_matches_reference_path(self):
        header = bytes(range(80))
        fast = scan_nonce_lanes(
            header, (1 << 256) - 1, 123, 131,
            lanes=64, workers=1, optimized=True, max_candidates=1,
        )
        reference = scan_nonce_lanes(
            header, (1 << 256) - 1, 123, 131,
            lanes=64, workers=1, optimized=False, max_candidates=1,
        )
        self.assertEqual(fast.candidates[0].digest_hex, reference.candidates[0].digest_hex)
        self.assertEqual(fast.candidates[0].hash_value, reference.candidates[0].hash_value)


    def test_all_64_lanes_exhaust_nonqualifying_window_without_overlap(self):
        header = bytes(range(80))
        result = scan_nonce_lanes(
            header, 0, 5, 105, lanes=64, workers=2,
            max_candidates=1,
        )
        self.assertEqual(result.attempts, 100)
        self.assertEqual(result.candidates, ())
        self.assertEqual(result.chunks_completed, 64)

    def test_invalid_lane_count_is_rejected(self):
        with self.assertRaises(ValueError):
            scan_nonce_lanes(bytes(80), 1, 0, 10, lanes=0)


if __name__ == "__main__":
    unittest.main()
