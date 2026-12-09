"""STED, the published adaptive SDN DDoS detector we compare against, and its
EGL-gated variant.

Reference: Zhang, Wang, Taha, Bou-Harb, Tao, "When Time Meets Space: Entropy
Integration and Dynamic Threshold for Adaptive DDoS Detection in SDN",
arXiv:2608.15642, 2026; reference code at github.com/johnzhang777/sted_sdn.

This is an independent reimplementation of the detector from the paper and the
equations in that code (the repository ships no licence, so nothing is copied),
written to fit our Detector/Verdict interface so it can run next to Static,
EWMA, HST and CUSUM on identical traffic.

How STED works (and why it is in our study):
  * Each window of packets yields a spatial entropy -- the normalised Shannon
    entropy of a feature key pair, by default (destination_ip, destination_port)
    -- and a temporal entropy of binned inter-arrival times. They are fused as
        s = beta * spatial + (1 - beta) * temporal.
  * A DDoS flood concentrates traffic on the victim, which LOWERS the key-pair
    entropy, so STED alarms when s falls to or below an adaptive LOWER threshold
        threshold = max(EWMA(s) - k * EWMA_std(s), 0).
  * Crucially, the EWMA is updated only from windows STED itself labels normal
    (s > threshold). That is the "learn from my own verdict" property every
    detector in this study shares, and the one the frog-boiling attack exploits:
    a slow ramp keeps s just above the sinking threshold, so the threshold is
    dragged down and the flood is never caught.

STEDWithEGL changes exactly one thing: the EWMA is updated only when the
Learning Gate is also open (completion evidence present). The alarm rule is
untouched -- EGL repairs what the detector learns, not how it decides -- so a
frozen threshold lets the deepening ramp finally cross it.

Live feature source (laptop): STED needs per-packet fields, not the aggregate
counters, so on the testbed a sniffer on a mirror of the server's switch port
builds each window as a list of dicts with keys 'destination_ip',
'destination_port' (and any other key_pair fields) plus 'timestamp'. That
mirror-port extractor is the one piece that runs live; the detector below is
exercised here on synthetic windows (see test_sted.py).
"""

import math
from collections import Counter

from egl.detectors import Verdict

KEY_PAIR = ("destination_ip", "destination_port")


def normalized_entropy(items):
    """Shannon entropy of the multiset `items`, divided by log2(#distinct).

    0 when everything is identical (a flood concentrated on one value) and ~1
    when values are spread evenly. Matches STED's utils/entropy.py convention.
    """
    counter = Counter(items)
    total = sum(counter.values())
    if total == 0 or len(counter) <= 1:
        return 0.0
    h = -sum((c / total) * math.log2(c / total) for c in counter.values())
    return h / math.log2(len(counter))


def spatial_entropy(packets, key_pair=KEY_PAIR):
    return normalized_entropy(tuple(p[f] for f in key_pair) for p in packets)


def temporal_entropy(packets, time_bin=0.001):
    if len(packets) < 2:
        return 0.0
    ts = [p["timestamp"] for p in packets]
    diffs = [round((ts[i] - ts[i - 1]) / time_bin) * time_bin for i in range(1, len(ts))]
    return normalized_entropy(diffs)


class STEDDetector:
    """Faithful STED. Call observe_window(packets, pkts_per_sec)."""

    name = "sted"

    def __init__(self, alpha=0.1, k=4.0, beta=0.5, warmup_steps=3,
                 time_bin=0.001, key_pair=KEY_PAIR, pps_freeze=800, egl_gated=False):
        self.alpha, self.k, self.beta = alpha, k, beta
        self.warmup_steps, self.time_bin, self.key_pair = warmup_steps, time_bin, key_pair
        self.pps_freeze, self.egl_gated = pps_freeze, egl_gated
        self._buf = []            # warm-up entropies
        self.ema = self.ema_sq = None
        self.threshold = None     # None while warming
        self._prev = None

    @property
    def warming(self):
        return self.threshold is None

    def _calc(self, s):
        self.ema = self.alpha * s + (1 - self.alpha) * self.ema
        self.ema_sq = self.alpha * s * s + (1 - self.alpha) * self.ema_sq
        std = math.sqrt(max(self.ema_sq - self.ema ** 2, 0.0))
        return max(self.ema - self.k * std, 0.0)

    def _update_threshold(self, s, pps):
        """STED's DynamicThreshold.update, reimplemented (incl. its two guards)."""
        if len(self._buf) < self.warmup_steps:
            self._buf.append(s)
            if len(self._buf) < self.warmup_steps:
                return None
            self.ema = sum(self._buf) / len(self._buf)
            self.ema_sq = sum(v * v for v in self._buf) / len(self._buf)
        th = self._calc(s)
        if self._prev:
            if pps > self.pps_freeze:          # at high rate, never lower it
                th = max(th, self._prev)
            elif (self._prev - th) / self._prev > 0.1:   # clamp a fast drop
                th = self._prev * 0.9
        self._prev = th
        return th

    def observe_window(self, packets, pkts_per_sec=0.0, gate_open=True):
        spatial = spatial_entropy(packets, self.key_pair)
        temporal = temporal_entropy(packets, self.time_bin)
        s = self.beta * spatial + (1 - self.beta) * temporal

        if self.threshold is None:
            th = self._update_threshold(s, pkts_per_sec)
            if th is not None:
                self.threshold = th
            return Verdict(False, s, th, False, True)

        if s > self.threshold:                 # STED labels this window normal
            learned = (not self.egl_gated) or gate_open
            if learned:                        # ... and learns from it
                self.threshold = self._update_threshold(s, pkts_per_sec)
            return Verdict(False, s, self.threshold, learned, False)
        return Verdict(True, s, self.threshold, False, False)   # entropy fell: attack


def make(names):
    """'sted,sted_egl' -> [STEDDetector(), STEDDetector(egl_gated=True)]"""
    table = {"sted": lambda: STEDDetector(),
             "sted_egl": lambda: STEDDetector(egl_gated=True)}
    return [table[n.strip()]() for n in names.split(",") if n.strip()]
