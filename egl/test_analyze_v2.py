"""Pipeline tests for analyze_v2 on SYNTHETIC recorded runs. These check the
analysis mechanics only; they are not experimental results.
    python3 -m unittest egl.test_analyze_v2
"""

import csv
import os
import tempfile
import unittest

from egl import analyze_v2 as V


def write_detector_csv(path, rows):
    keys = ["wall_time", "syn_rate", "srv_tx_rate", "completion",
            "completion_legacy", "resp_ratio", "gate_open", "gate_reason", "anchor_syn"]
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=keys)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in keys})


def ramp_run(path):
    """60 s of ~6 SYN/s normal, then a spoofed ramp whose completion falls."""
    rows, syn = [], 6.0
    for t in range(140):
        if t < 60:
            s, comp = 6.0, 1.0
        else:
            s = min(60.0, 6.0 * (1.02 ** (t - 60)))     # ramp to ~10x
            comp = max(0.02, 6.0 / s)                    # spoofed: completion ~ 1/m
        rows.append({"wall_time": t, "syn_rate": "%.2f" % s, "srv_tx_rate": "%.2f" % (s * 0.3),
                     "completion": "%.3f" % comp})
    write_detector_csv(path, rows)
    return {"t_users": 0, "t_event": 60, "t_end": 140}


def crowd_run(path):
    """A real flash crowd: load rises x5 but completion stays ~1 (served)."""
    rows = []
    for t in range(140):
        s = 6.0 if t < 60 else min(30.0, 6.0 * (1.05 ** (t - 60)))
        rows.append({"wall_time": t, "syn_rate": "%.2f" % s, "srv_tx_rate": "%.2f" % (s * 0.3),
                     "completion": "1.000"})
    write_detector_csv(path, rows)
    return {"t_users": 0, "t_event": 60, "t_end": 140}


class OperatingCurveTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.ramp = [(ramp_run(os.path.join(self.d, "ramp.csv")), os.path.join(self.d, "ramp.csv"))]
        self.crowd = [(crowd_run(os.path.join(self.d, "crowd.csv")), os.path.join(self.d, "crowd.csv"))]

    def rows_for(self, family):
        oc = V.operating_curve(self.ramp, self.crowd, kappas=(3.0,))
        return {r["family"]: r for r in oc}[family]

    def test_plain_ewma_is_boiled_gate_is_not(self):
        plain = self.rows_for("EWMA")["ramp_amplification"]
        gated = self.rows_for("EWMA+gate")["ramp_amplification"]
        # plain EWMA either misses the ramp (--) or catches it only very late;
        # the gate catches it at a low amplification
        self.assertNotEqual(gated, "--")
        g = float(gated.split()[0])
        self.assertLess(g, 5.0)
        if plain != "--":
            self.assertGreater(float(plain.split()[0]), g)

    def test_gate_quiet_on_crowd(self):
        # the gate must not turn the flash crowd into a false alarm
        self.assertEqual(self.rows_for("EWMA+gate")["crowd_fa_pct"], 0.0)

    def test_static_false_alarms_on_crowd(self):
        # a static threshold tight enough to catch ramps fires on the crowd
        self.assertGreater(self.rows_for("Static")["crowd_fa_pct"], 0.0)


class EvidenceTest(unittest.TestCase):
    def test_measured_k_and_evidence_compare(self):
        d = tempfile.mkdtemp()
        tele = os.path.join(d, "x_telemetry.csv")
        with open(tele, "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["wall_time", "srv_tx_rate", "fin_rate"])
            for t in range(10):
                w.writerow([t, 24.0, 6.0])          # 4 packets per connection
        self.assertAlmostEqual(V.measured_k(tele), 4.0)


if __name__ == "__main__":
    unittest.main()
