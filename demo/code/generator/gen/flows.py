"""One flow's addresses and TCP sequence state, and rendering of its segments into frames.

Client addressing is gen_pcap.py's: flow n uses client IP CLIENT_BASE + n // span and port base + n % span, with
TCP ports 1024-65023 and UDP ports 40000-48999 (see its note on UDP originator flips).
"""
from collections import namedtuple

import gen_pcap
from gen.frames import ACK, FIN, SYN, tcp_frame, udp_frame

Endpoints = namedtuple("Endpoints", "transport client_ip server_ip client_port server_port")
PORT_RANGES = {"tcp": (gen_pcap.SPORT_BASE, gen_pcap.SPORT_SPAN),
               "udp": (gen_pcap.UDP_SPORT_BASE, gen_pcap.UDP_SPORT_SPAN)}


def client_endpoint(flow_number, transport):
    base, span = PORT_RANGES[transport]
    return gen_pcap.CLIENT_BASE + flow_number // span, base + flow_number % span


class Flow:
    __slots__ = ("endpoints", "segments", "index", "seq", "delay", "kind")

    def __init__(self, endpoints, segments, initial_seqs, delay=0, kind=""):
        self.kind = kind
        self.endpoints = endpoints
        self.segments = segments
        self.index = 0
        self.seq = list(initial_seqs) if initial_seqs else None    # [client next seq, server next seq]
        self.delay = delay


def render(flow, segment, eth, ident):
    ends = flow.endpoints
    if segment.from_client:
        src, dst, sport, dport = ends.client_ip, ends.server_ip, ends.client_port, ends.server_port
    else:
        src, dst, sport, dport = ends.server_ip, ends.client_ip, ends.server_port, ends.client_port
    if ends.transport == "udp":
        return udp_frame(eth, src, dst, sport, dport, segment.payload, ident)
    side = 0 if segment.from_client else 1
    seq = flow.seq[side]
    ack = flow.seq[1 - side] if segment.flags & ACK else 0
    flow.seq[side] = (seq + len(segment.payload) + (1 if segment.flags & (SYN | FIN) else 0)) & 0xFFFFFFFF
    return tcp_frame(eth, src, dst, sport, dport, seq, ack, segment.flags, segment.payload, ident)
