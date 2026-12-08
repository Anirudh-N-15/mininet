"""Published baselines we compare EGL against. Pure Python.

So far:
  * SynFinCUSUM -- Wang, Zhang & Shin, "Detecting SYN Flooding Attacks",
    IEEE INFOCOM 2002. A non-parametric CUSUM on the normalised difference
    between connection *openings* and *closings*. It is the natural answer to
    the reviewer question "why not just use the completion evidence as the
    detector instead of as a learning gate?", and the point of including it is
    to show where that fails: it alarms on any SYN/FIN imbalance, so packet
    loss (SYN retransmissions) and a server that is slow to close during a
    legitimate crowd both drive it to a false alarm, whereas EGL only *pauses
    learning* in those moments.

Both baselines use the same Detector interface as egl/detectors.py so the
detector app can run them side by side with Static/EWMA/HST:

    det.observe(x, dt, allow_learning) -> Verdict

Unlike the EGL detectors, SynFinCUSUM is *meant* to see FIN/RST counts: it is a
detector built on that evidence, not a volume detector wrapped by the gate.
"""

import math

from egl.detectors import MIN_WARM, Detector, Verdict


class SynFinCUSUM(Detector):
    """Wang et al. 2002, adapted to our per-window counters.

    Each window has x["syn"] openings and (x["fin"] + x["rst"]) closings.
    Let F be a slow estimate of the closing rate. The normalised imbalance is
        D_n = (openings - closings) / F
    and a non-parametric CUSUM accumulates its excess over a tolerance a:
        g_n = max(0, g_{n-1} + D_n - a),   alarm if g_n > h.
    In normal traffic openings ~ closings, so D_n ~ 0 < a and g decays to 0.
    A SYN flood makes openings >> closings, so g climbs past h.

    Parameters
      a   tolerance on the normalised imbalance (normal fluctuation stays below)
      h   CUSUM alarm threshold (how long/large an excess must persist)
      beta_norm  EWMA weight for the closing-rate normaliser F
      use_rst    count RSTs as closings too (a connection refused is "closed");
                 the SYN-vs-FIN-only variant is Wang's original
    """

    name = "cusum"

    def __init__(self, a=1.0, h=5.0, beta_norm=0.1, warmup=20, use_rst=True):
        self.a, self.h = a, h
        self.beta_norm, self.warmup, self.use_rst = beta_norm, warmup, use_rst
        self._warm, self.fhat, self.g = [], None, 0.0

    @property
    def warming(self):
        return self.fhat is None

    def _closings(self, x):
        return x.get("fin", 0.0) + (x.get("rst", 0.0) if self.use_rst else 0.0)

    def observe(self, x, dt=1.0, allow_learning=True):
        openings, closings = x["syn"], self._closings(x)
        if self.fhat is None:
            if self._warm_step(closings, allow_learning):
                self.fhat = max(sum(self._warm) / len(self._warm), 1.0)
            return Verdict(False, 0.0, None, allow_learning, True)
        d = (openings - closings) / max(self.fhat, 1.0)
        self.g = max(0.0, self.g + d - self.a)
        alarm = self.g > self.h
        learn = (not alarm) and allow_learning   # the gate can pause F updates
        if learn:
            self.fhat = (1 - self.beta_norm) * self.fhat + self.beta_norm * closings
        return Verdict(alarm, self.g, self.h, learn, False)


def make(names):
    """'cusum,cusum_synonly' -> [SynFinCUSUM(), SynFinCUSUM(use_rst=False)]"""
    table = {
        "cusum": lambda: SynFinCUSUM(),
        "cusum_synonly": lambda: SynFinCUSUM(use_rst=False),
    }
    return [table[n.strip()]() for n in names.split(",") if n.strip()]
