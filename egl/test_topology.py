"""Structural tests for the three topologies (no Mininet run needed: Topo is
a pure description). python3 -m unittest egl.test_topology"""

import unittest

from egl import topology as T
from egl.scenario import CROWD_HOSTS, GATEWAY_HOST

USERS = ("h2", "h3", "h6")          # check_step3 / check_step5
ALL = ("egl", "egl_border", "egl_fattree")


def neighbours(topo, node):
    return {peer for peer, _ in topo.ports[node].values()}


def build(name):
    return T.topos[name]()


class TopologyTest(unittest.TestCase):
    def test_server_port_matches_config_for_every_topology(self):
        for name in ALL:
            topo = build(name)
            dpid, port = T.SERVER_LOCATION[name]
            sw = [s for s in topo.switches() if int(topo.nodeInfo(s)["dpid"], 16) == dpid]
            self.assertEqual(len(sw), 1, name)
            self.assertEqual(topo.port(sw[0], T.SERVER_HOST)[0], port, name)

    def test_every_role_exists_everywhere(self):
        need = set(T.ATTACKERS) | set(CROWD_HOSTS) | set(USERS) | {GATEWAY_HOST, T.SERVER_HOST}
        for name in ALL:
            self.assertTrue(need <= set(build(name).hosts()), name)

    def test_host_addresses_do_not_collide_with_pools(self):
        # client pools use 10.0.0.20-229 and bot addresses 10.0.0.230-253
        for name in ALL:
            topo = build(name)
            for h in topo.hosts():
                last = int(topo.nodeInfo(h)["ip"].split("/")[0].split(".")[-1])
                self.assertLess(last, 20, "%s %s" % (name, h))

    def test_fattree_shape(self):
        topo = build("egl_fattree")
        self.assertEqual(len(topo.switches()), 20)          # 4 core + 8 agg + 8 edge
        self.assertEqual(len(topo.hosts()), 16)
        self.assertEqual(len(topo.links()), 48)             # 16 host + 16 edge-agg + 16 agg-core
        for s in topo.switches():
            self.assertTrue(topo.nodeInfo(s).get("stp"), s)  # loops need spanning tree
            self.assertEqual(len(topo.ports[s]), 4, s)      # k = 4 ports per switch

    def test_border_puts_attackers_behind_one_switch(self):
        topo = build("egl_border")
        border = neighbours(topo, "sb")
        self.assertTrue(set(T.ATTACKERS) <= border)        # every attacker behind sb
        self.assertIn(GATEWAY_HOST, border)                 # so is the Internet gateway
        self.assertNotIn(T.SERVER_HOST, border)

    def test_fattree_traffic_crosses_pods(self):
        # the server's pod (2) must not contain the gateway or every user,
        # otherwise the "larger topology" would never use the core
        topo = build("egl_fattree")
        pod2 = neighbours(topo, "e20") | neighbours(topo, "e21")
        self.assertNotIn(GATEWAY_HOST, pod2)
        self.assertFalse(set(USERS) <= pod2)


if __name__ == "__main__":
    unittest.main()
