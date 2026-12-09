#!/usr/bin/env python3
"""The protected web server (h10): python's http.server with a realistic backlog.

    python3 -m egl.web_server [port] [backlog] [header_timeout_s]

python3 -m http.server listens with a backlog of only 5 connections, far below
real servers (nginx and Apache default to 511). With 5 slots, a handful of
spoofed SYNs would lock out every user and exaggerate the damage, so we use 511.
Each response closes its connection (HTTP/1.0), so every visit ends in a FIN.

Options (all off by default, so earlier experiments are unchanged):

  header_timeout_s / EGL_HTTP_TIMEOUT
      how long a connection may sit without a complete request before the
      server closes it. Real servers set this (nginx client_header_timeout
      60 s, Apache RequestReadTimeout): the standard first defence against
      slow-header (Slowloris) clients, and the T_h of the lag analysis.

  EGL_HTTP_DELAY  (seconds)
      a slow application: wait this long before answering each request. The
      connection stays open longer, so the server's FIN arrives later. This is
      the "server slow to close during a flash crowd" impairment, under which a
      detector that alarms on SYN-FIN imbalance (Wang et al. CUSUM) misfires
      while EGL only pauses learning.

  EGL_HTTP_KEEPALIVE=1
      speak HTTP/1.1 and keep connections open between requests (persistent
      HTTP). One connection then carries many responses and closes -- with the
      server's FIN -- only when the client leaves. Used with the keep-alive
      user mode to compare FIN evidence (delayed by connection lifetime) with
      PSH response evidence (one round trip).
"""

import os
import sys
import time
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer


class Server(ThreadingHTTPServer):
    request_queue_size = 511   # = listen() backlog, the nginx/Apache default
    daemon_threads = True


def _float(raw):
    return float(raw) if raw not in (None, "") else None


def make_handler(timeout=None, delay=None, keepalive=False):
    """A request handler class with the given options."""

    class Handler(SimpleHTTPRequestHandler):
        protocol_version = "HTTP/1.1" if keepalive else "HTTP/1.0"

        def do_GET(self):
            if delay:
                time.sleep(delay)
            super().do_GET()

        def log_message(self, *args):   # one line per request is too noisy
            pass

    # StreamRequestHandler applies this as the connection's socket timeout, so a
    # client that stops sending mid-headers (or an idle keep-alive connection)
    # is dropped after `timeout` seconds.
    Handler.timeout = timeout
    return Handler


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 80
    if len(sys.argv) > 2:
        Server.request_queue_size = int(sys.argv[2])
    timeout = _float(sys.argv[3] if len(sys.argv) > 3 else os.environ.get("EGL_HTTP_TIMEOUT"))
    delay = _float(os.environ.get("EGL_HTTP_DELAY"))
    keepalive = os.environ.get("EGL_HTTP_KEEPALIVE", "0") == "1"
    handler = make_handler(timeout, delay, keepalive)
    os.chdir(os.environ.get("EGL_HTTP_ROOT", "/tmp"))
    srv = Server(("", port), handler)
    sys.stderr.write("web_server: port=%d backlog=%d header_timeout=%s delay=%s keepalive=%s\n"
                     % (port, Server.request_queue_size, timeout, delay, keepalive))
    srv.serve_forever()


if __name__ == "__main__":
    main()
