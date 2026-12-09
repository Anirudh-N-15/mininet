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
  evidence.csv         FIN-completion vs normalised PSH-response: the share of
                       event windows in which each would close the gate, to
                       decide which evidence the gate uses (keep-alive / Slowloris).
  impairments.csv/.tex EGL vs the Wang CUSUM under loss / RTT / slow server
                       (the paper's tab:cusum).
  overhead.csv / .tex  controller CPU, OpenFlow msgs/s, packet-ins, flow-table
                       size, and per-window compute per detector.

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
def _attack_dir(eval_dir, atk):
    """Where the detection runs for one attack type live. Accepts either layout:
    <eval>/detection_<atk>/  or a sibling campaign folder  <eval>/../eval_<atk>/detection/
    (what EVAL=results/eval_<atk> ./egl/run_eval.sh produces). SYN also falls
    back to the v1 <eval>/detection/."""
    eval_dir = os.path.abspath(eval_dir)
    cands = [os.path.join(eval_dir, "detection_%s" % atk),
             os.path.join(os.path.dirname(eval_dir), "eval_%s" % atk, "detection")]
    if atk == "syn":
        cands.append(os.path.join(eval_dir, "detection"))
    return next((d for d in cands if os.path.isdir(d)), None)


def per_attack_table(eval_dir, attacks=ATTACKS):
    """Table II: detection across attack types (see _attack_dir for layouts)."""
    rows = []
    for atk in attacks:
        d = _attack_dir(eval_dir, atk)
        if d is None:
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
def _median(v):
    s = sorted(v)
    return None if not s else (s[len(s) // 2] if len(s) % 2 else 0.5 * (s[len(s) // 2 - 1] + s[len(s) // 2]))


def evidence_compare(detector_csv, t_event=None, t_end=None, tau=0.7):
    """Would each kind of evidence have closed the gate during the event?

    FIN evidence: the logged completion ratio, compared with tau directly.
    PSH evidence: resp_ratio normalised by b_hat, its median before the event
    (responses per request in normal traffic), then compared with tau.
    On a legitimate keep-alive crowd the gate should stay OPEN (low % closed);
    under an attack it should CLOSE (high % closed). -> the gate-signal choice.
    """
    rows = A.load_rows(detector_csv)
    t = lambda r: float(r["wall_time"])
    pre = [r for r in rows if t_event is None or t(r) < t_event]
    ev = [r for r in rows if t_event is not None and t_event <= t(r) <= (t_end or 1e18)]
    b_hat = _median([float(r["resp_ratio"]) for r in pre if r.get("resp_ratio")])
    fin = [float(r["completion"]) for r in ev if r.get("completion")]
    psh = [float(r["resp_ratio"]) / b_hat for r in ev if r.get("resp_ratio") and b_hat]
    pct = lambda v: round(100.0 * sum(1 for e in v if e < tau) / len(v), 1) if v else None
    mean = lambda v: round(sum(v) / len(v), 3) if v else None
    return {"b_hat": None if b_hat is None else round(b_hat, 3),
            "fin_mean": mean(fin), "psh_norm_mean": mean(psh),
            "fin_gate_closed_pct": pct(fin), "psh_gate_closed_pct": pct(psh),
            "event_windows": len(ev)}


def evidence_table(stage_dir, tau=0.7):
    rows = []
    for name, sc, s, csv_path in A.detection_runs(stage_dir):
        if not os.path.exists(csv_path):
            continue
        c = s.get("conditions", {})
        r = {"run": name, "scenario": sc, "attacker": s.get("attacker", "spoofed"),
             "keepalive_s": c.get("keepalive_s", 0)}
        r.update(evidence_compare(csv_path, s.get("t_event"), s.get("t_end"), tau))
        rows.append(r)
    return rows


# ------------------------------------------------------- impairments --
def condition_label(c):
    parts = []
    if c.get("loss_pct"):
        parts.append("loss %g%%" % c["loss_pct"])
    if c.get("delay_ms"):
        parts.append("RTT +%g ms" % c["delay_ms"])
    if c.get("server_delay_s"):
        parts.append("slow server %g s" % c["server_delay_s"])
    if c.get("syncookies"):
        parts.append("SYN cookies")
    return ", ".join(parts) or "baseline"


def impairments_table(stage_dir, dets=("ewma_egl", "cusum", "cusum_synonly", "ewma", "static")):
    """Per condition: crowd runs with a false alarm, and ramp detection, for the
    detectors that matter to the 'gate, not detector' argument."""
    groups = {}
    for _, sc, s, _ in A.detection_runs(stage_dir):
        groups.setdefault((condition_label(s.get("conditions", {})), sc), []).append(s)
    rows = []
    for (cond, sc), runs in sorted(groups.items()):
        for d in dets:
            hits = [r["detectors"][d] for r in runs if d in r.get("detectors", {})]
            if not hits:
                continue
            row = {"condition": cond, "scenario": sc, "detector": A.NAMES.get(d, d)}
            if sc == "crowd":
                fa = sum(1 for h in hits if h["alarm_windows"] > 0 or h["alarms_in_warmup"] > 0)
                row["result"] = "false alarm in %d/%d" % (fa, len(hits))
            else:
                caught = [h for h in hits if h["first_alarm_s"] is not None]
                m = A.mean_ci([h["x_fold_at_first_alarm"] for h in caught])
                row["result"] = "detected %d/%d at %s" % (len(caught), len(hits), A.fmt(m[0], m[1], 2) + "x")
            rows.append(row)
    return rows


# ---------------------------------------------------------- overhead --
def overhead_table(stage_dir):
    """Controller cost per run: CPU, OpenFlow messages, packet-ins, flow-table
    size (from *_overhead.csv) and per-window compute (from *_detectors.csv)."""
    rows = []
    for path in sorted(glob.glob(os.path.join(stage_dir, "*_overhead.csv"))):
        tag = os.path.basename(path)[:-len("_overhead.csv")]
        ov = A.load_rows(path)
        num = lambda key: [float(r[key]) for r in ov if r.get(key) not in (None, "")]
        mean = lambda v: round(sum(v) / len(v), 2) if v else None
        flows = num("flow_count")
        row = {"run": tag, "cpu_pct_mean": mean(num("cpu_pct")),
               "cpu_pct_max": max(num("cpu_pct")) if num("cpu_pct") else None,
               "msgs_in_ps": mean(num("msgs_in_ps")), "msgs_out_ps": mean(num("msgs_out_ps")),
               "packet_in_ps": mean(num("packet_in_ps")),
               "flow_count_max": int(max(flows)) if flows else None}
        det_csv = os.path.join(stage_dir, tag + "_detectors.csv")
        if os.path.exists(det_csv):
            dr = A.load_rows(det_csv)
            gate = [float(r["gate_us"]) for r in dr if r.get("gate_us")]
            row["gate_us_median"] = round(_median(gate), 1) if gate else None
            for col in (dr[0].keys() if dr else ()):
                if col.endswith("_us") and col != "gate_us":
                    v = [float(r[col]) for r in dr if r.get(col)]
                    row[col.replace("_us", "_us_median")] = round(_median(v), 1) if v else None
        rows.append(row)
    return rows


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

    imp = impairments_table(os.path.join(args.eval, "impairments"))
    A.write_csv(os.path.join(report, "impairments.csv"), imp)
    A.write_tex(os.path.join(report, "impairments.tex"), imp,
                "Evidence as a gate vs.\\ as a detector under benign impairments.", "tab:cusum")
    ev = evidence_table(os.path.join(args.eval, "evidence"))
    A.write_csv(os.path.join(report, "evidence.csv"), ev)
    ov = overhead_table(os.path.join(args.eval, "overhead"))
    A.write_csv(os.path.join(report, "overhead.csv"), ov)
    A.write_tex(os.path.join(report, "overhead.tex"), ov, "Controller overhead.", "tab:overhead")

    print("v2 analysis written to", report)
    print("rows: operating curve %d | per-attack %d | impairments %d | evidence %d | overhead %d"
          % (len(oc), len(pa), len(imp), len(ev), len(ov)))


if __name__ == "__main__":
    main()
