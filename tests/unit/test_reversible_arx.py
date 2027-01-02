import random
import unittest

from mining.barrel_roll import (
    ARX_MASK,
    arx_mix_pair,
    arx_unmix_pair,
    arx_mix_state,
    arx_unmix_state,
    arx_state_round,
    arx_state_round_inverse,
    rotl,
    rotr,
)


class ReversibleArxTests(unittest.TestCase):
    def test_pair_round_trip_boundaries(self):
        values = (0, 1, ARX_MASK, 0x80000000, 0x12345678)
        for a in values:
            for b in values:
                self.assertEqual(arx_unmix_pair(*arx_mix_pair(a, b)), (a, b))

    def test_state_round_has_exact_register_shift_inverse(self):
        state = tuple(range(8))
        self.assertEqual(arx_state_round_inverse(arx_state_round(state)), state)
        self.assertEqual(
            arx_state_round(state),
            (0x1000, 0x305, 0x5000, 0x609, 0x9000, 0x50D, 0xD000, 0x1),
        )

    def test_multiround_state_unfolds_without_reinitialization(self):
        rng = random.Random(0xC0FFEE)
        for _ in range(100):
            state = tuple(rng.getrandbits(32) for _ in range(8))
            for rounds in (0, 1, 2, 7, 32):
                transformed = arx_mix_state(state, rounds)
                self.assertEqual(arx_unmix_state(transformed, rounds), state)

    def test_rotation_inverse_and_boolean_rejection(self):
        for value in (0, 1, ARX_MASK, 0xA5A5A5A5):
            for shift in (0, 1, 7, 12, 31, 32, 65):
                self.assertEqual(rotr(rotl(value, shift), shift), value)
        for call in (
            lambda: rotl(True, 7),
            lambda: rotl(1, True),
            lambda: rotl(1, 7, True),
            lambda: rotr(1, True),
            lambda: arx_mix_pair(True, 0),
            lambda: arx_unmix_pair(0, True),
            lambda: arx_mix_state((0,) * 8, True),
            lambda: arx_mix_state((0,) * 7),
        ):
            with self.assertRaises((TypeError, ValueError)):
                call()

    def test_round_limit_is_bounded(self):
        with self.assertRaises(ValueError):
            arx_mix_state((0,) * 8, 10001)

    def test_lane_count_is_bounded(self):
        from mining.barrel_roll import interleave_lanes
        with self.assertRaises(ValueError):
            interleave_lanes(b"bounded", lane_count=257)


if __name__ == "__main__":
    unittest.main()
