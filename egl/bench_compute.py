#!/usr/bin/env python3
"""Per-window compute cost of each detector and of the Learning Gate.

    python3 -m egl.bench_compute [--windows 2000] [--out results/eval/report/compute.csv]

Feeds every detector the same synthetic stream of per-second windows (normal
traffic) and times one window of work: the gate's decision, each rate-based
detector's observe(), and STED's observe_window() on a 400-packet window (its
default). Reports median and p95 microseconds per window.

This is a microbenchmark of the algorithms, independent of Mininet. Run it on
the same machine as the campaign so the numbers in the paper share hardware.
STED's cost includes building its entropy from the 400 packets, which is the
point of the comparison: EGL's evidence is a handful of counters per window.
"""

import argparse
import csv
import os
import random
import statistics
import time

from egl.baselines import SynFinCUSUM
from egl.detectors import EWMA, HST, Static
from egl.gate import LearningGate
from egl.sted import STEDDetector


def _stream(n, seed=1):
    rng = random.Random(seed)
    for _ in range(n):
        s = max(0.0, rng.gauss(6.0, 0.8))
        yield {"syn": s, "srv_tx": s * 7.0, "fin": s, "rst": 0.0}, 1.0


def _packets(rng, n=400):
    t, pkts = 0.0, []
    for _ in range(n):
        t += rng.expovariate(200.0)
        pkts.append({"destination_ip": "10.0.1.%d" % rng.randint(1, 254),
                     "destination_port": rng.randint(1, 65535), "timestamp": t})
    return pkts


def _time(fn, n):
    out = []
    for args in n:
        t0 = time.perf_counter()
        fn(*args)
        out.append((time.perf_counter() - t0) * 1e6)
    return out


def bench(windows=2000):
    rows = []
    gate = LearningGate(tau=0.7)
    stream = list(_stream(windows))
    rows.append(("gate.decide", _time(lambda x, dt: gate.decide(x, 1.0), stream)))
    for name, det in (("static", Static()), ("ewma", EWMA()), ("hst", HST()),
                      ("cusum", SynFinCUSUM())):
        rows.append((name, _time(lambda x, dt, d=det: d.observe(x, dt), stream)))
    g2, e2 = LearningGate(tau=0.7), EWMA()
    rows.append(("ewma+gate", _time(
        lambda x, dt: e2.observe(x, dt, allow_learning=g2.decide(x, 1.0).open), stream)))
    rng = random.Random(2)
    wins = [(_packets(rng), 400.0) for _ in range(max(50, windows // 20))]
    sted = STEDDetector()
    rows.append(("sted (400-pkt window)", _time(sted.observe_window, wins)))
    out = []
    for name, us in rows:
        us.sort()
        out.append({"component": name, "windows": len(us),
                    "median_us": round(statistics.median(us), 2),
                    "p95_us": round(us[int(0.95 * (len(us) - 1))], 2)})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--windows", type=int, default=2000)
    ap.add_argument("--out", default="results/eval/report/compute.csv")
    a = ap.parse_args()
    rows = bench(a.windows)
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    for r in rows:
        print("%-24s median %8.2f us   p95 %8.2f us" % (r["component"], r["median_us"], r["p95_us"]))
    print("written to", a.out)


if __name__ == "__main__":
    main()
