"""Measure what the controller pays: OpenFlow messages, CPU, memory, flow table.

    ryu-manager ... egl.egl_controller egl.detector_app [egl.mitigator_app] egl.overhead_app
    EGL_OVERHEAD_CSV=results/.../run_overhead.csv  (required: no CSV, no measuring)

Every Ryu app runs in one process, so this app sees the whole controller:
  * outgoing messages: Datapath.send_msg is wrapped, so every message any app
    sends (stats requests, flow mods, meter mods, packet-outs) is counted by type;
  * incoming messages: ofproto_parser.msg (which parses every message a switch
    sends) is wrapped, so packet-ins, stats replies and echoes are all counted;
  * CPU: the process's CPU time per second of wall time (time.process_time);
  * flow-table size: an aggregate-stats request to the server's switch every
    EGL_OVERHEAD_FLOW_EVERY seconds (5 by default). Those requests and replies
    are measurement traffic and are excluded from the msgs_*_ps totals.

The wrapping is installed once per process and only counts; it never changes a
message. If Ryu's internals differ from what we expect, the app logs an error
and still records CPU and memory.
"""

import csv
import os

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import MAIN_DISPATCHER, DEAD_DISPATCHER, set_ev_cls
from ryu.lib import hub

from egl.config import EGLConfig
from egl.overhead import COLUMNS, OverheadMeter

_INSTALLED = {"done": False}


def _install_hooks(meter, logger):
    if _INSTALLED["done"]:
        return
    try:
        from ryu.controller import controller
        from ryu.ofproto import ofproto_parser

        orig_send = controller.Datapath.send_msg

        def send_msg(self, msg, *args, **kwargs):
            meter.count_out(type(msg).__name__)
            return orig_send(self, msg, *args, **kwargs)

        controller.Datapath.send_msg = send_msg

        orig_parse = ofproto_parser.msg

        def parse(*args, **kwargs):
            m = orig_parse(*args, **kwargs)
            if m is not None:
                meter.count_in(type(m).__name__)
            return m

        ofproto_parser.msg = parse
        _INSTALLED["done"] = True
    except Exception as exc:   # never break the controller over measurement
        logger.error("overhead hooks not installed (%s): only CPU/memory recorded", exc)


class OverheadApp(app_manager.RyuApp):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.path = os.environ.get("EGL_OVERHEAD_CSV")
        self.cfg = EGLConfig.from_env()
        self.meter = OverheadMeter()
        self.server_dp = None
        self.every = float(os.environ.get("EGL_OVERHEAD_FLOW_EVERY", "5"))
        if not self.path:
            self.logger.info("EGL_OVERHEAD_CSV not set: overhead app idle")
            return
        _install_hooks(self.meter, self.logger)
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        self._fh = open(self.path, "w", newline="", encoding="utf-8")
        self._csv = csv.DictWriter(self._fh, fieldnames=COLUMNS)
        self._csv.writeheader()
        hub.spawn(self._loop)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state(self, ev):
        dp = ev.datapath
        if ev.state == MAIN_DISPATCHER and dp.id == self.cfg.server_dpid:
            self.server_dp = dp
        elif ev.state == DEAD_DISPATCHER and self.server_dp is dp:
            self.server_dp = None

    @set_ev_cls(ofp_event.EventOFPAggregateStatsReply, MAIN_DISPATCHER)
    def _aggregate(self, ev):
        self.meter.flow_count = ev.msg.body.flow_count

    def _loop(self):
        since_flow = self.every
        while True:
            hub.sleep(1.0)
            since_flow += 1.0
            dp = self.server_dp
            if dp is not None and since_flow >= self.every:
                parser, ofp = dp.ofproto_parser, dp.ofproto
                dp.send_msg(parser.OFPAggregateStatsRequest(
                    dp, 0, ofp.OFPTT_ALL, ofp.OFPP_ANY, ofp.OFPG_ANY, 0, 0, parser.OFPMatch()))
                since_flow = 0.0
            self._csv.writerow(self.meter.sample())
            self._fh.flush()
