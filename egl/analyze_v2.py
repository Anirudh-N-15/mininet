"""v2 analysis: the operating-curve figure and the multi-attack / evidence
helpers, built on top of analyze_eval.

    python3 -m egl.analyze_v2 [--eval results/eval]

It adds, without touching analyze_eval's v1 outputs:
  operating_curve.csv / fig_operating_curve.png
        THE headline figure. For each detector family it sweeps the detector's
        own sensitivity and plots, by offline replay of the recorded runs,
        x = flash-crowd runs with a false alarm (%)  against
        y = amplification of normal at first detection on the slow ramp.
        A good detector sits bottom-left (few false alarms, caught early);
        plain adaptive detectors sit top (boiled -> huge amplification);
        a static threshold sits right (false-alarms on crowds). EGL pulls the
        adaptive detector into the bottom-left corner.
  per_attack.csv / .tex
        Table I across attack types (syn/ack/udp/slowloris), built by running
        analyze_eval's detection table on each per-attack stage directory.
  measured_k.csv       packets per completed connection (the k in the packet
                       amplification bound), from a telemetry CSV's normal phase.
  evidence_compare.csv FIN-completion vs PSH-response ratio per phase, to decide
                       which evidence the gate should use (keep-alive / Slowloris).

Everything is computed FROM the recorded runs. With no runs present each output
is empty -- this module never invents a measurement.

The operating-curve replay uses the rate-based detectors (Static, EWMA, and
EWMA+gate), which are fully determined by the detector CSV. STED needs
per-packet windows and CUSUM needs the FIN/RST counts, so their points come
from live runs at several sensitivities, appended to operating_curve.csv by the
campaign; they are not replayable from the aggregate CSV.
"""

import argparse
import csv
import glob
import os

from egl import analyze_eval as A
from egl.detectors import EWMA, Static
from egl.gate import LearningGate

ATTACKS = ("syn", "ack", "udp", "slowloris")
KAPPAS = (1.0, 1.5, 2.0, 2.5, 3.0, 4.0, 5.0, 6.0)


# ------------------------------------------------------- operating curve --
def _replay(rows, make_det, t_event, t_end, bmean, tau=0.7, gated=False):
    """One recorded run through one detector. -> (pre-event alarms, amplification
    at first alarm after the event or None)."""
    d = make_det()
    gate = LearningGate(tau=tau) if gated else None
    pre, first = 0, None
    for r in rows:
        if not r.get("syn_rate"):
            continue
        x = {"syn": float(r["syn_rate"]), "srv_tx": float(r.get("srv_tx_rate") or 0.0)}
        comp = float(r["completion"]) if r.get("completion") else None
        allow = gate.decide(x, comp).open if gated else True
        v = d.observe(x, allow_learning=allow)
        if not v.alarm:
            continue
        w = float(r["wall_time"])
        if w < t_event:
            pre += 1
        elif first is None and w <= t_end:
            first = x["syn"] / bmean if bmean else None
    return pre, first


def _trace(csv_path, summary):
    """Recorded rows after warm-up, the event time, end time, and the pre-event
    mean SYN rate -- the inputs every replay needs."""
    rows = A.load_rows(csv_path)
    t_users = summary.get("t_users") or 0
    t_event = summary.get("t_event")
    t_end = summary.get("t_end", 1e18)
    if t_event is None:
        return None
    rows = [r for r in rows if r.get("wall_time") and float(r["wall_time"]) >= t_users + 6]
    base = [float(r["syn_rate"]) for r in rows
            if r.get("syn_rate") and float(r["wall_time"]) < t_event]
    bmean = sum(base) / len(base) if base else None
    return rows, t_event, t_end, bmean


FAMILIES = {
    "Static": (lambda k: (lambda: Static(kappa=k)), False),
    "EWMA": (lambda k: (lambda: EWMA(kappa=k)), False),
    "EWMA+gate": (lambda k: (lambda: EWMA(kappa=k)), True),
}


def operating_curve(ramp_runs, crowd_runs, kappas=KAPPAS):
    """ramp_runs / crowd_runs: [(summary, detector_csv_path)].
    -> rows [{family, kappa, crowd_fa_pct, ramp_amplification, detected}]."""
    ramp = [t for t in (_trace(c, s) for s, c in ramp_runs if os.path.exists(c)) if t]
    crowd = [t for t in (_trace(c, s) for s, c in crowd_runs if os.path.exists(c)) if t]
    rows = []
    for fam, (factory, gated) in FAMILIES.items():
        for k in kappas:
            make_det = factory(k)
            amps = []
            for rws, te, tend, bm in ramp:
                _, first = _replay(rws, make_det, te, tend, bm, gated=gated)
                amps.append(first)
            caught = [a for a in amps if a is not None]
            fa = 0
            for rws, te, tend, bm in crowd:
                pre, first = _replay(rws, make_det, te, tend, bm, gated=gated)
                if pre > 0 or first is not None:
                    fa += 1
            rows.append({
                "family": fam, "kappa": k,
                "crowd_fa_pct": round(100 * fa / len(crowd), 1) if crowd else "",
                "ramp_amplification": A.fmt(A.mean_ci(caught)[0], None, 2) if caught else "--",
                "detected": "%d/%d" % (len(caught), len(amps)) if amps else "0/0",
            })
    return rows


def plot_operating_curve(report, rows):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return
    pts = {}
    for r in rows:
        if r["crowd_fa_pct"] == "" or r["ramp_amplification"] == "--":
            continue
        y = float(r["ramp_amplification"].split(" ")[0])
        pts.setdefault(r["family"], []).append((float(r["crowd_fa_pct"]), y))
    if not pts:
        return
    colors = {"Static": "#a8a7a1", "EWMA": "#eb6834", "EWMA+gate": "#2a78d6"}
    fig, ax = plt.subplots(figsize=(6, 4.2))
    for fam, ps in pts.items():
        ps.sort()
        ax.plot([p[0] for p in ps], [p[1] for p in ps], marker="o", lw=2,
                color=colors.get(fam, "#444"), label=fam)
    ax.set_xlabel("flash-crowd runs with a false alarm (%)", fontsize=9)
    ax.set_ylabel("amplification of normal at first detection (x)", fontsize=9)
    ax.set_title("Security vs. adaptivity: sweeping each detector's sensitivity",
                 loc="left", fontsize=11)
    ax.grid(color="#e4e3df", lw=0.8)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    ax.legend(frameon=False, fontsize=9)
    fig.tight_layout()
    fig.savefig(os.path.join(report, "fig_operating_curve.png"), dpi=200)
    plt.close(fig)


# ------------------------------------------------- multi-attack Table I --
def per_attack_table(eval_dir, attacks=ATTACKS):
    """Table I across attack types. Expects per-attack detection dirs named
    detection_<attack>/ (the v2 campaign writes these); falls back to the v1
    'detection' dir for SYN."""
    rows = []
    for atk in attacks:
        d = os.path.join(eval_dir, "detection_%s" % atk)
        if not os.path.isdir(d) and atk == "syn":
            d = os.path.join(eval_dir, "detection")
        if not os.path.isdir(d):
            continue
        for r in A.detection_table(A.detection_runs(d)):
            r = dict(r)
            r["attack"] = atk
            rows.append(r)
    return rows


# --------------------------------------------------------- measured k --
def measured_k(telemetry_csv):
    """Packets per completed connection during the normal (pre-event) phase:
    total packets to the server divided by server FINs. The k in the packet
    amplification bound. Reads a telemetry CSV that logs srv_tx and fin."""
    rows = A.load_rows(telemetry_csv)
    tx = sum(float(r.get("srv_tx_rate") or r.get("srv_tx") or 0) for r in rows)
    fin = sum(float(r.get("fin_rate") or r.get("fin") or 0) for r in rows)
    return (tx / fin) if fin else None


# ----------------------------------------------- FIN vs PSH evidence --
def evidence_compare(detector_csv):
    """Mean FIN-completion and PSH-response ratio over a run, for deciding which
    evidence the gate uses on keep-alive crowds and Slowloris."""
    rows = A.load_rows(detector_csv)
    comp = [float(r["completion"]) for r in rows if r.get("completion")]
    resp = [float(r["resp_ratio"]) for r in rows if r.get("resp_ratio")]
    mean = lambda v: round(sum(v) / len(v), 3) if v else None
    return {"fin_completion_mean": mean(comp), "psh_response_mean": mean(resp),
            "n_windows": len(rows)}


# --------------------------------------------------------------- main --
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--eval", default="results/eval")
    args = ap.parse_args()
    report = os.path.join(args.eval, "report")
    os.makedirs(report, exist_ok=True)

    det = A.detection_runs(os.path.join(args.eval, "detection"))
    ramp = [(s, p) for _, sc, s, p in det if sc == "ramp"]
    crowd = [(s, p) for _, sc, s, p in det if sc == "crowd"]
    oc = operating_curve(ramp, crowd)
    A.write_csv(os.path.join(report, "operating_curve.csv"), oc)
    plot_operating_curve(report, oc)

    pa = per_attack_table(args.eval)
    A.write_csv(os.path.join(report, "per_attack.csv"), pa)
    A.write_tex(os.path.join(report, "per_attack.tex"), pa,
                "Detection across attack types (abrupt vs slow ramp).", "tab:per-attack")

    for tele in sorted(glob.glob(os.path.join(args.eval, "**", "*_telemetry.csv"),
                                 recursive=True))[:1]:
        k = measured_k(tele)
        if k is not None:
            A.write_csv(os.path.join(report, "measured_k.csv"),
                        [{"telemetry": os.path.basename(tele), "packets_per_connection": round(k, 2)}])

    print("v2 analysis written to", report)
    print("operating curve rows:", len(oc), "| per-attack rows:", len(pa))


if __name__ == "__main__":
    main()
