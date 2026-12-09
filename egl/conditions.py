"""Experimental conditions shared by check_step3 / check_step5. Pure Python.

One place defines the v2 knobs, so both harnesses accept the same flags and
record them the same way in every result JSON (the paper's setup table comes
from these records, not from memory):

  --topo egl|egl_border|egl_fattree   topology
  --syncookies                        server SYN cookies ON (Linux default)
  --loss PCT                          packet loss on every user access link
  --delay-ms MS                       extra RTT on every user access link
  --server-delay S                    slow application (seconds per response)
  --header-timeout S                  server header/idle timeout (Slowloris T_h)
  --keepalive S                       users hold persistent connections S seconds
"""

TOPOS = ("egl", "egl_border", "egl_fattree")


def netem_cmd(intf, loss_pct=0.0, delay_ms=0.0):
    """tc command putting loss and/or one-way delay on `intf`, or None."""
    parts = []
    if delay_ms:
        parts.append("delay %gms" % delay_ms)
    if loss_pct:
        parts.append("loss %g%%" % loss_pct)
    if not parts:
        return None
    return "tc qdisc replace dev %s root netem %s" % (intf, " ".join(parts))


def server_env(delay=None, header_timeout=None, keepalive=False):
    """Environment prefix for the web server command line ('' if default)."""
    env = []
    if delay:
        env.append("EGL_HTTP_DELAY=%g" % delay)
    if header_timeout:
        env.append("EGL_HTTP_TIMEOUT=%g" % header_timeout)
    if keepalive:
        env.append("EGL_HTTP_KEEPALIVE=1")
    return (" ".join(env) + " ") if env else ""


def add_condition_args(ap):
    ap.add_argument("--topo", default="egl", choices=TOPOS)
    ap.add_argument("--syncookies", action="store_true",
                    help="server SYN cookies on (default off, as in v1)")
    ap.add_argument("--loss", type=float, default=0.0, help="%% loss on user links")
    ap.add_argument("--delay-ms", type=float, default=0.0, help="extra RTT on user links")
    ap.add_argument("--server-delay", type=float, default=0.0,
                    help="slow application: seconds before each response")
    ap.add_argument("--header-timeout", type=float, default=0.0,
                    help="server closes connections idle this long (0 = never)")
    ap.add_argument("--keepalive", type=float, default=0.0,
                    help="users keep connections open this many seconds (0 = one per request)")
    return ap


def condition_kwargs(args):
    """argparse namespace -> Scenario(**kwargs)."""
    return dict(topo=args.topo, syncookies=args.syncookies, loss_pct=args.loss,
                delay_ms=args.delay_ms, server_delay=args.server_delay or None,
                header_timeout=args.header_timeout or None, keepalive=args.keepalive)


def describe(args):
    """The conditions as recorded in a result JSON."""
    return {"topo": args.topo, "syncookies": bool(args.syncookies),
            "loss_pct": args.loss, "delay_ms": args.delay_ms,
            "server_delay_s": args.server_delay, "header_timeout_s": args.header_timeout,
            "keepalive_s": args.keepalive}
