"""What gets installed in each OpenFlow table. Pure data: no Ryu import here.

Table 0 = telemetry: a few counting rules, every one of them ends in
          "goto table 1", so counting never changes where packets go.
Table 1 = forwarding: an ordinary MAC-learning switch.

A packet matches at most ONE rule per table, so the counting rules must be
disjoint. They are, because they differ in direction (to / from the server) and
in which TCP flags are required.
"""

# TCP flag bits (RFC 9293)
FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10

TELEMETRY_TABLE = 0
FORWARD_TABLE = 1

# Cookies tag our rules so the stats reply can be decoded without guessing.
COOKIE_SYN = 0xE6100001     # client SYN -> server           (detector input x_n)
COOKIE_FIN = 0xE6100002     # server FIN, from server's port (completion evidence)
COOKIE_SYNACK = 0xE6100003  # server SYN-ACK                 (diagnostic)
COOKIE_BYPASS = 0xE6100004  # step 5: SYN from a verified client, skips the meter
# v2: evidence that generalises completion beyond SYN floods. Every one is
# pinned to the server's own port, so an off-path host cannot forge it.
COOKIE_RST = 0xE6100005     # server RST   (answer to a stray ACK: ACK flood)
COOKIE_ICMP = 0xE6100006    # server ICMP port-unreachable (answer to UDP flood)
COOKIE_PSH = 0xE6100007     # server data segment (PSH): response evidence e_rsp
COOKIE_DEFAULT = 0xE6100000  # table-0 catch-all -> table 1
# several bypass rules share one cookie: their counts are summed
COUNTER_NAMES = {COOKIE_SYN: "syn", COOKIE_FIN: "fin", COOKIE_SYNACK: "synack",
                 COOKIE_BYPASS: "bypass", COOKIE_RST: "rst", COOKIE_ICMP: "icmp",
                 COOKIE_PSH: "psh"}

IPV4, TCP, UDP, ICMP = 0x0800, 6, 17, 1


def syn_fields(cfg):
    """Match for a client's connection attempt to the server (SYN set, ACK clear)."""
    return dict(eth_type=IPV4, ip_proto=TCP, ipv4_dst=cfg.server_ip,
                tcp_dst=cfg.server_tcp_port, tcp_flags=(SYN, SYN | ACK))


def fin_fields(cfg):
    """Match for a FIN sent by the server, arriving on the server's own port."""
    return dict(in_port=cfg.server_ofport, eth_type=IPV4, ip_proto=TCP,
                ipv4_src=cfg.server_ip, tcp_src=cfg.server_tcp_port,
                tcp_flags=(FIN, FIN))


def telemetry_rules(cfg):
    """[(name, priority, cookie, match_fields)] for the server's edge switch.

    match_fields is a plain dict that becomes OFPMatch(**fields).
    tcp_flags=(value, mask): bits in mask must equal bits in value.
    """
    to_server = dict(eth_type=IPV4, ip_proto=TCP,
                     ipv4_dst=cfg.server_ip, tcp_dst=cfg.server_tcp_port)
    # in_port pins the evidence to the server's own cable: an outside host
    # cannot inject packets that arrive on that port, so it cannot fake FINs.
    from_server = dict(in_port=cfg.server_ofport, eth_type=IPV4, ip_proto=TCP,
                       ipv4_src=cfg.server_ip, tcp_src=cfg.server_tcp_port)
    # A packet matches the single highest-priority rule it fits, so the
    # server-side rules are ordered so that a close counts as a close even when
    # the closing segment also carries data (FIN|PSH): fin/rst (100) outrank the
    # data rule psh (80). SYN+ACK (90) is the handshake, never data or a close.
    return [
        # SYN set, ACK clear = a connection *attempt* (not the server's SYN-ACK)
        ("syn", 100, COOKIE_SYN, dict(to_server, tcp_flags=(SYN, SYN | ACK))),
        # FIN set = the server is closing a connection that really existed
        ("fin", 100, COOKIE_FIN, dict(from_server, tcp_flags=(FIN, FIN))),
        # RST from the server = it refused a segment with no socket behind it,
        # e.g. a stray ACK in an ACK flood. Unforgeable: it leaves the server.
        ("rst", 100, COOKIE_RST, dict(from_server, tcp_flags=(RST, RST))),
        # ICMP type 3 code 3 from the server = port unreachable, its answer to a
        # UDP datagram to a closed port (a UDP flood on the web server).
        ("icmp", 100, COOKIE_ICMP,
         dict(in_port=cfg.server_ofport, eth_type=IPV4, ip_proto=ICMP,
              ipv4_src=cfg.server_ip, icmpv4_type=3, icmpv4_code=3)),
        # SYN+ACK = server answered an attempt (useful to explain the plots)
        ("synack", 90, COOKIE_SYNACK,
         dict(from_server, tcp_flags=(SYN | ACK, SYN | ACK | FIN))),
        # PSH from the server = a data segment: it actually served a request.
        # Arrives within one RTT of the request, so it is response evidence that
        # (unlike FIN) is not delayed by connection lifetime or Slowloris.
        ("psh", 80, COOKIE_PSH,
         dict(from_server, tcp_flags=(PSH, PSH | RST | SYN))),
    ]
