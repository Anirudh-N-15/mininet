"""Experiment topologies.

    egl          s1 (h1..h5, h11) --- s3 (core, h12) --- s2 (h6..h10)
    egl_border   sb (h1..h5, h11, h12) --- s3 (core) --- s2 (h6..h10)
    egl_fattree  k=4 fat-tree: 4 core, 8 aggregation, 8 edge switches, 16 hosts

Every topology uses the same host names and addresses, so scenario.py, the
attack split (h1, h11, h12), the user hosts and the gateway (h5) work
unchanged. Only where the hosts attach, and therefore where the server sits,
differs: SERVER_LOCATION gives (dpid, port) per topology, which must match
EGL_SERVER_DPID / EGL_SERVER_OFPORT for the controller (run_eval.sh sets them).

Mininet numbers switch ports in the order links are added; each topology adds
the server switch's links first so the server's port is fixed and documented.
"""

from mininet.topo import Topo

SERVER_HOST, SERVER_IP = "h10", "10.0.0.10"
SERVER_DPID, SERVER_OFPORT = 2, 6          # the flat topology (the v1 default)
ATTACKERS = ("h1", "h11", "h12")

FATTREE_SERVER_DPID, FATTREE_SERVER_OFPORT = 0x304, 2
SERVER_LOCATION = {
    "egl": (SERVER_DPID, SERVER_OFPORT),
    "egl_border": (SERVER_DPID, SERVER_OFPORT),
    "egl_fattree": (FATTREE_SERVER_DPID, FATTREE_SERVER_OFPORT),
}
STP_TOPOS = ("egl_fattree",)   # redundant paths: OVS Spanning Tree must be on
STP_ROOT = {"egl_fattree": "c0"}   # pin the spanning-tree root on a core switch


def _host(topo, n):
    return topo.addHost("h%d" % n, ip="10.0.0.%d/24" % n)


class EGLTopology(Topo):
    """s2's first link is to s3 (port 1), then h6..h10 get ports 2..6, so the
    server h10 is s2 port 6. h11 and h12 are added after every s2 link."""

    def build(self, datapath="kernel"):
        opts = dict(protocols="OpenFlow13", datapath=datapath)
        s1 = self.addSwitch("s1", dpid="1", **opts)
        s2 = self.addSwitch("s2", dpid="2", **opts)
        s3 = self.addSwitch("s3", dpid="3", **opts)
        self.addLink(s1, s3)
        self.addLink(s2, s3)
        for n in range(1, 6):
            self.addLink(_host(self, n), s1)
        for n in range(6, 11):
            self.addLink(_host(self, n), s2)
        # extra attackers on two other switches (added last: s2 ports unchanged)
        self.addLink(_host(self, 11), s1)
        self.addLink(_host(self, 12), s3)


class EGLBorderTopology(Topo):
    """Threat-model realism: all external traffic enters through one border.

        sb (h1..h5, h11, h12) --- s3 (core) --- s2 (h6..h10, server h10)

    In the flat topology a controller could stop spoofing by validating source
    addresses per access port. Real floods arrive at the domain's border,
    where one port carries many hosts and cannot be validated. Here every
    attacker (h1, h11, h12), the external users (h2..h4) and the Internet
    gateway (h5) sit behind the border switch sb; the internal users (h6..h9)
    and the server stay on s2. The server is still s2 port 6.
    """

    def build(self, datapath="kernel"):
        opts = dict(protocols="OpenFlow13", datapath=datapath)
        s2 = self.addSwitch("s2", dpid="2", **opts)
        s3 = self.addSwitch("s3", dpid="3", **opts)
        sb = self.addSwitch("sb", dpid="4", **opts)
        self.addLink(s2, s3)                       # s2 port 1
        for n in range(6, 11):                     # s2 ports 2..6, h10 = 6
            self.addLink(_host(self, n), s2)
        self.addLink(sb, s3)
        for n in (1, 2, 3, 4, 5, 11, 12):
            self.addLink(_host(self, n), sb)


class EGLFatTreeTopology(Topo):
    """A k=4 fat-tree (Al-Fares et al., SIGCOMM 2008): 4 pods of 2 edge and 2
    aggregation switches, 4 core switches, 2 hosts per edge switch.

    Hosts are numbered pod by pod, so h1..h4 are in pod 0, h5..h8 in pod 1,
    h9..h12 in pod 2 and h13..h16 in pod 3. The server h10 is the second host
    of edge switch e20 (pod 2): dpid 0x304, port 2. Users, attackers and the
    gateway are spread over all pods, so their traffic crosses the core.

    The fat-tree has redundant paths and the learning switch floods unknown
    destinations, so OVS Spanning Tree is enabled on every switch (stp=True);
    scenario.py waits for it to converge before starting traffic.
    """

    def build(self, datapath="kernel", k=4):
        opts = dict(protocols="OpenFlow13", datapath=datapath, stp=True)
        half = k // 2
        core = [self.addSwitch("c%d" % j, dpid="%x" % (0x100 + j), **opts)
                for j in range(half * half)]
        agg, edge = {}, {}
        for p in range(k):
            for i in range(half):
                agg[p, i] = self.addSwitch("a%d%d" % (p, i), dpid="%x" % (0x200 + p * half + i), **opts)
                edge[p, i] = self.addSwitch("e%d%d" % (p, i), dpid="%x" % (0x300 + p * half + i), **opts)
        # 1) hosts first, so every edge switch has its hosts on ports 1..half
        n = 1
        for p in range(k):
            for i in range(half):
                for _ in range(half):
                    self.addLink(_host(self, n), edge[p, i])
                    n += 1
        # 2) edge <-> aggregation, full bipartite inside a pod
        for p in range(k):
            for i in range(half):
                for j in range(half):
                    self.addLink(edge[p, i], agg[p, j])
        # 3) aggregation switch j of every pod <-> core switches j*half .. j*half+half-1
        for p in range(k):
            for j in range(half):
                for m in range(half):
                    self.addLink(agg[p, j], core[j * half + m])


topos = {"egl": EGLTopology, "egl_border": EGLBorderTopology,
         "egl_fattree": EGLFatTreeTopology}
