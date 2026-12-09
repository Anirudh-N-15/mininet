"""Tests for the overhead meter and the compute benchmark.
    python3 -m unittest egl.test_overhead
"""

import unittest

from egl import bench_compute
from egl.overhead import OverheadMeter, parse_breakdown


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


class MeterTest(unittest.TestCase):
    def setUp(self):
        self.clock, self.cpu = Clock(), Clock()
        self.m = OverheadMeter(clock=self.clock, cpu=self.cpu, wall=lambda: 1000.0)

    def test_rates_cpu_and_measurement_excluded(self):
        for _ in range(4):
            self.m.count_out("OFPFlowStatsRequest")
        self.m.count_out("OFPPortStatsRequest")
        self.m.count_out("OFPAggregateStatsRequest")      # our own measurement
        for _ in range(6):
            self.m.count_in("OFPPacketIn")
        self.m.count_in("OFPAggregateStatsReply")
        self.clock.t, self.cpu.t = 2.0, 0.1                # 2 s wall, 0.1 s CPU
        row = self.m.sample()
        self.assertEqual(row["msgs_out_ps"], "2.50")       # 5 own messages / 2 s
        self.assertEqual(row["msgs_in_ps"], "3.00")        # 6 packet-ins / 2 s
        self.assertEqual(row["packet_in_ps"], "3.00")
        self.assertEqual(row["cpu_pct"], "5.00")           # 0.1 / 2 = 5 %
        self.assertEqual(parse_breakdown(row["out_breakdown"])["OFPAggregateStatsRequest"], 1)

    def test_sample_resets_the_interval(self):
        self.m.count_in("OFPPacketIn")
        self.clock.t = 1.0
        self.m.sample()
        self.clock.t = 2.0
        row = self.m.sample()
        self.assertEqual(row["msgs_in_ps"], "0.00")
        self.assertEqual(row["in_breakdown"], "")

    def test_flow_count_carried(self):
        self.m.flow_count = 37
        self.clock.t = 1.0
        self.assertEqual(self.m.sample()["flow_count"], 37)


class BenchTest(unittest.TestCase):
    def test_bench_runs_every_component(self):
        rows = bench_compute.bench(windows=100)
        names = [r["component"] for r in rows]
        for want in ("gate.decide", "ewma", "ewma+gate", "cusum", "sted (400-pkt window)"):
            self.assertIn(want, names)
        self.assertTrue(all(r["median_us"] >= 0 for r in rows))


if __name__ == "__main__":
    unittest.main()
