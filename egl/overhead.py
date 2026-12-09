"""Controller overhead accounting. Pure Python (the Ryu wrapper is overhead_app).

OverheadMeter counts OpenFlow messages by type in each direction and samples
the controller process's CPU and memory once per interval. One row per
interval:

    wall_time, dt, cpu_pct, rss_mb, flow_count,
    msgs_in_ps, msgs_out_ps, packet_in_ps, in_breakdown, out_breakdown

msgs_in_ps / msgs_out_ps EXCLUDE the meter's own measurement traffic
(MEASUREMENT kinds: the aggregate-stats request used to read the flow-table
size), so they report what EGL itself costs; the breakdown columns keep every
kind, measurement included, as "Kind:count;Kind:count" for transparency.
"""

import os
import time
from collections import Counter

MEASUREMENT = ("OFPAggregateStatsRequest", "OFPAggregateStatsReply")
COLUMNS = ["wall_time", "dt", "cpu_pct", "rss_mb", "flow_count",
           "msgs_in_ps", "msgs_out_ps", "packet_in_ps", "in_breakdown", "out_breakdown"]


def rss_mb():
    """Current resident memory of this process (Linux), or None."""
    try:
        with open("/proc/self/statm") as fh:
            pages = int(fh.read().split()[1])
        return pages * os.sysconf("SC_PAGE_SIZE") / 1e6
    except (OSError, ValueError, IndexError):
        return None


def _breakdown(counter):
    return ";".join("%s:%d" % kv for kv in sorted(counter.items()))


def parse_breakdown(text):
    """'A:1;B:2' -> {'A': 1, 'B': 2}"""
    out = {}
    for part in (text or "").split(";"):
        if ":" in part:
            k, v = part.split(":", 1)
            out[k] = int(v)
    return out


class OverheadMeter:
    def __init__(self, clock=time.monotonic, cpu=time.process_time, wall=time.time):
        self.clock, self.cpu, self.wall = clock, cpu, wall
        self._in, self._out = Counter(), Counter()
        self._t, self._c = clock(), cpu()
        self.flow_count = None

    def count_in(self, kind):
        self._in[kind] += 1

    def count_out(self, kind):
        self._out[kind] += 1

    def sample(self):
        """Close the interval: one row (dict) of rates since the last sample."""
        t, c = self.clock(), self.cpu()
        dt = max(t - self._t, 1e-9)
        own_in = sum(v for k, v in self._in.items() if k not in MEASUREMENT)
        own_out = sum(v for k, v in self._out.items() if k not in MEASUREMENT)
        row = {
            "wall_time": "%.3f" % self.wall(), "dt": "%.3f" % dt,
            "cpu_pct": "%.2f" % (100.0 * (c - self._c) / dt),
            "rss_mb": "" if rss_mb() is None else "%.1f" % rss_mb(),
            "flow_count": "" if self.flow_count is None else self.flow_count,
            "msgs_in_ps": "%.2f" % (own_in / dt), "msgs_out_ps": "%.2f" % (own_out / dt),
            "packet_in_ps": "%.2f" % (self._in.get("OFPPacketIn", 0) / dt),
            "in_breakdown": _breakdown(self._in), "out_breakdown": _breakdown(self._out),
        }
        self._in, self._out = Counter(), Counter()
        self._t, self._c = t, c
        return row
