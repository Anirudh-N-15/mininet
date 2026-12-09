#!/usr/bin/env python3
"""The protected web server (h10): python's http.server with a realistic backlog.

    python3 -m egl.web_server [port] [backlog] [header_timeout_s]

python3 -m http.server listens with a backlog of only 5 connections, far below
real servers (nginx and Apache default to 511). With 5 slots, a handful of
spoofed SYNs would lock out every user and exaggerate the damage, so we use 511.
Each response closes its connection (HTTP/1.0), so every visit ends in a FIN.

header_timeout_s (also EGL_HTTP_TIMEOUT) bounds how long a connection may sit
without a complete request line + headers before the server closes it. Real
servers set this (nginx client_header_timeout 60s, Apache RequestReadTimeout):
it is the standard first defence against slow-header (Slowloris) clients, and
it is the T_h parameter in the lag analysis. Default None = no timeout, the old
behaviour, so earlier experiments are unchanged. A finite value makes the
server send a FIN for a stalled slow connection once T_h elapses, which is what
turns a slow-header flood back into something the completion evidence can see.
"""

import os
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer


class Server(ThreadingHTTPServer):
    request_queue_size = 511   # = listen() backlog, the nginx/Apache default


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 80
    if len(sys.argv) > 2:
        Server.request_queue_size = int(sys.argv[2])
    # header-read timeout: argv[3], else EGL_HTTP_TIMEOUT, else None (no timeout)
    raw = sys.argv[3] if len(sys.argv) > 3 else os.environ.get("EGL_HTTP_TIMEOUT")
    timeout = float(raw) if raw not in (None, "") else None

    class Handler(SimpleHTTPRequestHandler):
        pass
    # StreamRequestHandler applies this as the connection's socket timeout, so a
    # client that stops sending mid-headers is dropped after `timeout` seconds.
    Handler.timeout = timeout

    os.chdir("/tmp")
    srv = Server(("", port), Handler)
    sys.stderr.write("web_server: port=%d backlog=%d header_timeout=%s\n"
                     % (port, Server.request_queue_size, timeout))
    srv.serve_forever()


if __name__ == "__main__":
    main()
