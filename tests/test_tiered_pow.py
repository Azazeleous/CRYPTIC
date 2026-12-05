import tempfile
import unittest
from pathlib import Path
from src.mining.tiered_pow import (
    NetbTailAnchor, TieredPowNonceDatabase, build_header_80, execute_bottom_to_top_progression,
    little_endian_leading_zero_bits, stage3_tamper_recover_and_build_adl,
    MathematicallyVerifiedSorter,
)

class TieredPowTests(unittest.TestCase):
    def test_little_endian_leading_zero_bits_walks_d31_to_d0(self):
        self.assertEqual(little_endian_leading_zero_bits(bytes(31)+b"\x01"), 7)
        self.assertEqual(little_endian_leading_zero_bits(bytes(32)), 256)

    def test_nonce_is_little_endian_in_completed_header(self):
        header=bytes(80)
        self.assertEqual(build_header_80(header,0x12345678)[76:80],bytes.fromhex("78563412"))

    def test_stage2_stage3_tick_and_stage4_consensus_digest(self):
        header=bytes(range(80))
        r=execute_bottom_to_top_progression(header,17,(1<<256)-1)
        self.assertTrue(r["stage2"]["tick"])
        self.assertTrue(r["stage3"]["tick"])
        self.assertTrue(r["stage4"]["tick"])
        self.assertTrue(r["stage4"]["meets_target"])

    def test_bit_flip_is_detected_and_adl_is_built(self):
        header=bytes(range(80)); r=execute_bottom_to_top_progression(header,9,(1<<256)-1)
        d=bytes.fromhex(r["stage4"]["digest_le"])
        audit=stage3_tamper_recover_and_build_adl(header,9,d)
        self.assertTrue(audit["bit_flip_detected"])
        self.assertIn("adl --recover",audit["adl_command"])

    def test_sqlite_cursor_resumes_at_solved_nonce_plus_one(self):
        with tempfile.TemporaryDirectory() as td:
            db=TieredPowNonceDatabase(Path(td)/"nonce_selections.db")
            start,_=db.allocate(100)
            header=bytes(range(80))
            r=execute_bottom_to_top_progression(header,23,(1<<256)-1,database=db,absolute_nonce=start+23)
            cp=db.checkpoint()
            self.assertEqual(cp["retained_absolute_nonce"],start+23)
            self.assertEqual(cp["next_rollover_absolute"],start+24)
            self.assertEqual(db.allocate(1)[0],start+24)


    def test_netb_tail_anchor_writes_backward_and_keeps_fixed_size(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"NETB.tail"
            anchor=NetbTailAnchor(path)
            first=anchor.append({"nonce":11,"digest":"ab"})
            second=anchor.append({"nonce":12,"digest":"cd"})
            self.assertEqual(path.stat().st_size,388608)
            self.assertLess(second["write_offset"],first["write_offset"])

    def test_total_order_sorter_proves_invariants(self):
        result=MathematicallyVerifiedSorter.sort_and_prove([b"zz",b"a",b"ab",b"a"])
        self.assertTrue(all(result["invariants"].values()))

if __name__=="__main__":
    unittest.main()
