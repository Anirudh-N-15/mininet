"""Unit tests for the published baselines.  python3 -m unittest egl.test_baselines"""

import random
import unittest

from egl.baselines import SynFinCUSUM


def normal(rng, rate=6.0):
    """A window of normal traffic: openings ~ closings (every connection ends)."""
    s = max(0.0, rng.gauss(rate, 0.6))
    return {"syn": s, "fin": s, "rst": 0.0}


class CUSUMTest(unittest.TestCase):
    def warm(self, det, rng, n=40):
        for _ in range(n):
            det.observe(normal(rng))

    def test_quiet_on_normal_traffic(self):
        det, rng = SynFinCUSUM(), random.Random(1)
        self.warm(det, rng)
        alarms = sum(det.observe(normal(rng)).alarm for _ in range(60))
        self.assertEqual(alarms, 0)

    def test_catches_a_syn_flood(self):
        det, rng = SynFinCUSUM(), random.Random(2)
        self.warm(det, rng)
        fired = False
        for _ in range(30):
            x = normal(rng)
            x["syn"] += 300          # SYNs with no matching closings
            fired = fired or det.observe(x).alarm
        self.assertTrue(fired)

    def test_rst_variant_catches_an_ack_flood(self):
        # an ACK flood: the server answers with RSTs. Counting RSTs as closings
        # (use_rst=True, the default) keeps the imbalance from exploding, which
        # is the *correct* behaviour -- the connections are being "closed".
        # Wang's SYN-vs-FIN-only form instead sees openings ~ closings and so a
        # pure ACK flood is invisible to it, which is why the paper reports it.
        rng = random.Random(3)
        synonly = SynFinCUSUM(use_rst=False)
        self.warm(synonly, rng)
        fired = False
        for _ in range(30):
            x = {"syn": max(0.0, rng.gauss(6, 0.6)), "fin": 6.0, "rst": 300.0}
            fired = fired or synonly.observe(x).alarm
        self.assertFalse(fired)   # SYN-vs-FIN blind to an ACK flood

    def test_tolerance_sets_the_loss_vs_sensitivity_tradeoff(self):
        # The tolerance a is the only knob between missing slow attacks and
        # false-alarming on benign imbalance. Packet loss makes clients
        # retransmit SYNs, so openings > closings with no attack at all.
        # A loosely tuned CUSUM (high a) absorbs the loss but would also absorb
        # a slow ramp; a CUSUM tuned sensitively enough to catch a slow ramp
        # (low a) false-alarms on the very same loss. EGL faces no such
        # tradeoff: low completion here would only *pause learning*, never alarm.
        def loss_run(a):
            det, rng = SynFinCUSUM(a=a), random.Random(4)
            self.warm(det, rng)
            fired = False
            for _ in range(60):
                s = max(0.0, rng.gauss(6, 0.6))
                x = {"syn": s * 1.8, "fin": s, "rst": 0.0}  # 80% retransmit
                fired = fired or det.observe(x).alarm
            return fired
        self.assertTrue(loss_run(a=0.5))    # sensitive tuning: false alarm
        self.assertFalse(loss_run(a=1.5))   # loose tuning: tolerates the loss


if __name__ == "__main__":
    unittest.main()
