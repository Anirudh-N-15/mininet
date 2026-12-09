"""STED baseline tests: reproduce its detection, its frog-boiling weakness, and
the EGL fix, on the real algorithm.  python3 -m unittest egl.test_sted"""

import random
import unittest

from egl.sted import STEDDetector, normalized_entropy

VICTIM = ("10.0.0.10", 80)


def window(rng, victim_fraction, n=400):
    """A packet window: a `victim_fraction` of packets target the victim (ip,port)
    (a flood), the rest are spread over many random destinations (normal)."""
    pkts, t = [], 0.0
    for _ in range(n):
        if rng.random() < victim_fraction:
            dip, dport = VICTIM
            t += 0.0001                      # flood is near-periodic: low time entropy
        else:
            dip = "10.0.1.%d" % rng.randint(1, 254)
            dport = rng.randint(1, 65535)
            t += rng.expovariate(1.0)        # normal arrivals: high time entropy
        pkts.append({"destination_ip": dip, "destination_port": dport, "timestamp": t})
    rng.shuffle(pkts)
    for i, p in enumerate(pkts):             # keep a monotone timeline after shuffle
        p["timestamp"] = i * 0.001 + (0.0 if i == 0 else rng.uniform(0, 0.001))
    return pkts


class EntropyTest(unittest.TestCase):
    def test_uniform_high_single_low(self):
        self.assertAlmostEqual(normalized_entropy(["a", "b", "c", "d"]), 1.0, places=6)
        self.assertEqual(normalized_entropy(["a"] * 10), 0.0)


class STEDTest(unittest.TestCase):
    def warm(self, det, rng, n=20):
        for _ in range(n):
            det.observe_window(window(rng, 0.0), pkts_per_sec=60.0)

    def test_catches_abrupt_flood(self):
        det, rng = STEDDetector(), random.Random(1)
        self.warm(det, rng)
        fired = any(det.observe_window(window(rng, 0.9), 60.0).alarm for _ in range(5))
        self.assertTrue(fired)

    def test_is_frog_boiled_by_a_slow_ramp(self):
        # victim fraction creeps up; STED keeps relabelling each window normal and
        # drags its threshold down, so the flood is never caught
        det, rng = STEDDetector(), random.Random(2)
        self.warm(det, rng)
        fired = False
        f = 0.0
        for _ in range(120):
            f = min(0.9, f + 0.0075)          # slow ramp to 90% victim traffic
            fired = fired or det.observe_window(window(rng, f), 60.0).alarm
        self.assertFalse(fired)               # boiled: no alarm

    def test_egl_gate_restores_detection_of_the_ramp(self):
        # same ramp, but the gate closes once the flood dominates (completion
        # evidence collapses), freezing the threshold so the ramp crosses it
        det, rng = STEDDetector(egl_gated=True), random.Random(2)
        self.warm(det, rng)
        fired = False
        f = 0.0
        for _ in range(120):
            f = min(0.9, f + 0.0075)
            completion = 1.0 - f              # spoofed flood -> completion falls
            fired = fired or det.observe_window(window(rng, f), 60.0,
                                                 gate_open=completion >= 0.7).alarm
        self.assertTrue(fired)                # caught


if __name__ == "__main__":
    unittest.main()
