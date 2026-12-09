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


class LayoutTest(unittest.TestCase):
    def test_per_attack_dirs_found_in_both_layouts(self):
        root = tempfile.mkdtemp()
        os.makedirs(os.path.join(root, "eval_syn", "detection"))      # SYN campaign
        os.makedirs(os.path.join(root, "eval_ack", "detection"))      # sibling layout
        os.makedirs(os.path.join(root, "eval_syn", "detection_udp"))  # nested layout
        ev = os.path.join(root, "eval_syn")
        self.assertTrue(V._attack_dir(ev, "syn").endswith(os.path.join("eval_syn", "detection")))
        self.assertTrue(V._attack_dir(ev, "ack").endswith(os.path.join("eval_ack", "detection")))
        self.assertTrue(V._attack_dir(ev, "udp").endswith("detection_udp"))
        self.assertIsNone(V._attack_dir(ev, "slowloris"))


class EvidenceChoiceTest(unittest.TestCase):
    def test_keepalive_crowd_closes_fin_gate_but_not_psh_gate(self):
        # Proposition 1: keep-alive crowd -> FIN completion lags (0.45 < tau),
        # but responses per request are unchanged, so normalised PSH stays ~1
        d = tempfile.mkdtemp()
        path = os.path.join(d, "ka.csv")
        rows = [{"wall_time": t, "syn_rate": "6", "completion": "1.000" if t < 60 else "0.450",
                 "resp_ratio": "4.000"} for t in range(120)]
        write_detector_csv(path, rows)
        r = V.evidence_compare(path, t_event=60, t_end=120)
        self.assertEqual(r["b_hat"], 4.0)
        self.assertEqual(r["fin_gate_closed_pct"], 100.0)
        self.assertEqual(r["psh_gate_closed_pct"], 0.0)

    def test_spoofed_flood_closes_both(self):
        d = tempfile.mkdtemp()
        path = os.path.join(d, "flood.csv")
        rows = [{"wall_time": t, "syn_rate": "6", "completion": "1.000" if t < 60 else "0.100",
                 "resp_ratio": "1.000" if t < 60 else "0.100"} for t in range(120)]
        write_detector_csv(path, rows)
        r = V.evidence_compare(path, t_event=60, t_end=120)
        self.assertEqual((r["fin_gate_closed_pct"], r["psh_gate_closed_pct"]), (100.0, 100.0))


def write_json(path, obj):
    import json
    with open(path, "w") as fh:
        json.dump(obj, fh)


class ImpairmentsOverheadTest(unittest.TestCase):
    def test_impairments_table_groups_by_condition(self):
        d = tempfile.mkdtemp()
        det = lambda alarm: {"alarms_in_warmup": 0, "alarm_windows": 3 if alarm else 0,
                             "first_alarm_s": 5.0 if alarm else None,
                             "x_fold_at_first_alarm": 1.2 if alarm else None}
        write_json(os.path.join(d, "loss5_r1_crowd.json"),
                   {"conditions": {"loss_pct": 5}, "detectors": {"cusum": det(True), "ewma_egl": det(False)}})
        write_json(os.path.join(d, "base_r1_crowd.json"),
                   {"conditions": {}, "detectors": {"cusum": det(False), "ewma_egl": det(False)}})
        rows = {(r["condition"], r["detector"]): r["result"] for r in V.impairments_table(d)}
        self.assertEqual(rows[("loss 5%", "CUSUM (SYN vs FIN+RST)")], "false alarm in 1/1")
        self.assertEqual(rows[("loss 5%", "EWMA+gate")], "false alarm in 0/1")
        self.assertEqual(rows[("baseline", "CUSUM (SYN vs FIN+RST)")], "false alarm in 0/1")

    def test_overhead_table(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "egl_r1_abrupt_overhead.csv"), "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["wall_time", "cpu_pct", "msgs_in_ps", "msgs_out_ps", "packet_in_ps", "flow_count"])
            w.writerow([1, 2.0, 2.0, 2.0, 0.0, 10])
            w.writerow([2, 4.0, 2.0, 2.0, 0.0, 12])
        with open(os.path.join(d, "egl_r1_abrupt_detectors.csv"), "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["wall_time", "gate_us", "ewma_egl_us"])
            for t, us in ((1, 3.0), (2, 5.0), (3, 4.0)):
                w.writerow([t, us, us * 2])
        (row,) = V.overhead_table(d)
        self.assertEqual(row["cpu_pct_mean"], 3.0)
        self.assertEqual(row["packet_in_ps"], 0.0)
        self.assertEqual(row["flow_count_max"], 12)
        self.assertEqual(row["gate_us_median"], 4.0)
        self.assertEqual(row["ewma_egl_us_median"], 8.0)


if __name__ == "__main__":
    unittest.main()
