import math, unittest
from src.physics.numeric_guard import NumericCycleMonitor, NumericStateError, require_finite_state

class NumericCycleGuardTests(unittest.TestCase):
    def test_nonfinite_state_fails_closed(self):
        with self.assertRaisesRegex(NumericStateError,"non_finite_solver_state"):
            require_finite_state({"H":math.nan,"L":1.0,"F_helm":math.inf})
    def test_observed_reset_pattern_and_nan_quarantine(self):
        monitor=NumericCycleMonitor(cycle_length=400,reset_phase=1)
        a=monitor.observe(200,0,{"H":math.nan,"L":math.nan,"F_helm":math.nan,"Re":4.54,"Quake":0.0})
        monitor.observe(400,0,{"H":math.nan,"L":math.nan,"F_helm":math.nan,"Re":4.54,"Quake":0.0})
        b=monitor.observe(401,1,{"H":math.nan,"L":math.nan,"F_helm":math.nan,"Re":2.28e5,"Quake":0.0})
        self.assertEqual(a.health,"RED"); self.assertTrue(b.expected_reset_boundary)
        self.assertEqual(b.reset_delta,1); self.assertFalse(b.unexpected_reset)
        self.assertTrue(b.reynolds_spike); self.assertEqual(b.health,"RED")
        self.assertEqual(b.nonfinite_fields,("F_helm","H","L"))
    def test_unexpected_reset_is_red(self):
        m=NumericCycleMonitor(); m.observe(200,0,{"H":1,"L":2,"F_helm":3,"Re":4.54})
        r=m.observe(250,1,{"H":1,"L":2,"F_helm":3,"Re":4.54})
        self.assertTrue(r.unexpected_reset); self.assertEqual(r.health,"RED")
    def test_finite_reynolds_spike_is_yellow(self):
        m=NumericCycleMonitor(); m.observe(200,0,{"H":1,"L":2,"F_helm":3,"Re":4.54})
        r=m.observe(201,0,{"H":1,"L":2,"F_helm":3,"Re":2.28e5})
        self.assertTrue(r.reynolds_spike); self.assertEqual(r.health,"YELLOW")
    def test_computation_counter_monotonic(self):
        m=NumericCycleMonitor(); v={"H":1,"L":2,"F_helm":3,"Re":4.54}; m.observe(200,0,v)
        with self.assertRaisesRegex(NumericStateError,"strictly_increasing"): m.observe(200,0,v)

if __name__=="__main__": unittest.main()
