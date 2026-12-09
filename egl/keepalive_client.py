#!/usr/bin/env python3
"""A legitimate user with persistent HTTP (keep-alive) connections.

    python3 -m egl.keepalive_client --server 10.0.0.10 --period 0.5 --lifetime 30
                                    [--log FILE] [--sources a,b,c] [--duration S]

Each connection stays open for `lifetime` seconds and carries one request every
`period` seconds; then the client closes it and opens a new one (from a random
source address if --sources is given). The server answers each request at once
(a PSH data segment), but sends its FIN only when the connection ends, i.e.
`lifetime` seconds after the SYN. This is the traffic under which FIN-based
completion evidence lags (Proposition 1, the lag condition) while PSH-based
response evidence does not; the server must run with EGL_HTTP_KEEPALIVE=1.

Log format matches scenario.curl_loop, so user_metrics reads it unchanged:
    <start epoch> <http code, 000 = failed> <connect seconds, 0 if reused>
"""

import argparse
import http.client
import random
import time


def run(server, port=80, period=0.5, lifetime=30.0, log=None, sources=None,
        duration=0.0, timeout=4.0):
    """Returns the number of (connections, requests) made."""
    end = time.time() + duration if duration else None
    conns = reqs = 0
    out = open(log, "a", buffering=1) if log else None
    try:
        while end is None or time.time() < end:
            src = random.choice(sources) if sources else None
            conn = http.client.HTTPConnection(
                server, port, timeout=timeout,
                source_address=(src, 0) if src else None)
            t_open = time.time()
            try:
                conn.connect()
                connect_s = time.time() - t_open
            except OSError:
                if out:
                    out.write("%.6f 000 0\n" % t_open)
                time.sleep(period)
                continue
            conns += 1
            first = True
            while time.time() - t_open < lifetime and (end is None or time.time() < end):
                t0 = time.time()
                try:
                    conn.request("GET", "/", headers={"Connection": "keep-alive"})
                    resp = conn.getresponse()
                    resp.read()
                    code = resp.status
                except (OSError, http.client.HTTPException):
                    if out:
                        out.write("%.6f 000 0\n" % t0)
                    break
                reqs += 1
                if out:
                    out.write("%.6f %03d %.6f\n" % (t0, code, connect_s if first else 0.0))
                first = False
                time.sleep(max(0.0, period - (time.time() - t0)))
            conn.close()
    finally:
        if out:
            out.close()
    return conns, reqs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", required=True)
    ap.add_argument("--port", type=int, default=80)
    ap.add_argument("--period", type=float, default=0.5)
    ap.add_argument("--lifetime", type=float, default=30.0)
    ap.add_argument("--log")
    ap.add_argument("--sources", default="")
    ap.add_argument("--duration", type=float, default=0.0, help="0 = run forever")
    a = ap.parse_args()
    run(a.server, a.port, a.period, a.lifetime, a.log,
        [s for s in a.sources.split(",") if s] or None, a.duration)


if __name__ == "__main__":
    main()
