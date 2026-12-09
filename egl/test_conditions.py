"""Tests for the v2 conditions, the server options and the keep-alive client.
The server tests start the real egl.web_server handler on localhost.
    python3 -m unittest egl.test_conditions
"""

import argparse
import os
import socket
import tempfile
import threading
import time
import unittest

from egl import conditions, keepalive_client, web_server


class ConditionsTest(unittest.TestCase):
    def test_netem_cmd(self):
        self.assertIsNone(conditions.netem_cmd("h2-eth0"))
        self.assertEqual(conditions.netem_cmd("h2-eth0", loss_pct=5),
                         "tc qdisc replace dev h2-eth0 root netem loss 5%")
        self.assertEqual(conditions.netem_cmd("s1-eth3", loss_pct=1, delay_ms=75),
                         "tc qdisc replace dev s1-eth3 root netem delay 75ms loss 1%")

    def test_server_env(self):
        self.assertEqual(conditions.server_env(), "")
        self.assertEqual(conditions.server_env(0.5, 60, True),
                         "EGL_HTTP_DELAY=0.5 EGL_HTTP_TIMEOUT=60 EGL_HTTP_KEEPALIVE=1 ")

    def test_args_round_trip(self):
        ap = conditions.add_condition_args(argparse.ArgumentParser())
        a = ap.parse_args(["--topo", "egl_fattree", "--loss", "5", "--syncookies",
                           "--server-delay", "0.5", "--keepalive", "30"])
        kw = conditions.condition_kwargs(a)
        self.assertEqual(kw["topo"], "egl_fattree")
        self.assertEqual((kw["loss_pct"], kw["server_delay"], kw["keepalive"]), (5.0, 0.5, 30.0))
        self.assertTrue(kw["syncookies"])
        self.assertIsNone(kw["header_timeout"])
        self.assertEqual(conditions.describe(a)["loss_pct"], 5.0)

    def test_defaults_are_v1(self):
        a = conditions.add_condition_args(argparse.ArgumentParser()).parse_args([])
        kw = conditions.condition_kwargs(a)
        self.assertEqual(kw, dict(topo="egl", syncookies=False, loss_pct=0.0, delay_ms=0.0,
                                  server_delay=None, header_timeout=None, keepalive=0.0))


def serve(**opts):
    """Start the real web_server handler on an ephemeral localhost port."""
    root = tempfile.mkdtemp()
    with open(os.path.join(root, "index.html"), "w") as fh:
        fh.write("ok")
    handler = web_server.make_handler(**opts)

    class H(handler):
        def __init__(self, *a, **k):
            super().__init__(*a, directory=root, **k)

    srv = web_server.Server(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def stop(srv):
    srv.shutdown()
    srv.server_close()


def read_all(s):
    data = b""
    while True:
        chunk = s.recv(4096)
        if not chunk:
            return data
        data += chunk


class ServerTest(unittest.TestCase):
    def test_keepalive_reuses_connections(self):
        srv, port = serve(keepalive=True)
        try:
            log = os.path.join(tempfile.mkdtemp(), "u.log")
            conns, reqs = keepalive_client.run("127.0.0.1", port, period=0.1, lifetime=0.6,
                                               log=log, duration=2.0)
            self.assertGreaterEqual(conns, 2)              # reconnects after each lifetime
            self.assertGreaterEqual(reqs, 3 * conns)        # several requests per connection
            with open(log) as fh:
                lines = fh.read().split()
            self.assertEqual(len(lines), 3 * reqs)          # "<t> <code> <connect>" each
            self.assertTrue(all(c == "200" for c in lines[1::3]))
        finally:
            stop(srv)

    def test_slow_server_delays_each_response(self):
        srv, port = serve(delay=0.3)
        try:
            t0 = time.time()
            with socket.create_connection(("127.0.0.1", port)) as s:
                s.sendall(b"GET / HTTP/1.0\r\n\r\n")
                data = read_all(s)
            self.assertGreaterEqual(time.time() - t0, 0.3)
            self.assertIn(b"200", data.split(b"\r\n")[0])
        finally:
            stop(srv)

    def test_header_timeout_closes_a_stalled_connection(self):
        # a slow-header client: request line sent, headers never finished
        srv, port = serve(timeout=0.5)
        try:
            with socket.create_connection(("127.0.0.1", port)) as s:
                s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n")
                s.settimeout(3)
                t0 = time.time()
                self.assertEqual(s.recv(4096), b"")         # server closed it
                self.assertLess(time.time() - t0, 2.0)
        finally:
            stop(srv)

    def test_default_is_http10_one_request_per_connection(self):
        srv, port = serve()
        try:
            with socket.create_connection(("127.0.0.1", port)) as s:
                s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
                s.settimeout(3)
                data = read_all(s)
            self.assertTrue(data.startswith(b"HTTP/1.0 200"))  # and then closed (FIN)
        finally:
            stop(srv)


if __name__ == "__main__":
    unittest.main()
