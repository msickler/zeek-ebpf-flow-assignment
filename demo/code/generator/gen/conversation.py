"""Turn application messages into the segment sequence of one flow.

A message is (from_client, bytes): one application write. TCP flows get a 3-way handshake, MSS-sized chunks with PSH
on each write's last chunk, a pure ACK from the receiver after every 2nd unacknowledged data segment (delayed ACK),
and FIN|ACK(c), FIN|ACK(s), ACK(c) teardown, as in gen_pcap.py. Seq/ack numbers are added when rendered.
"""
from collections import namedtuple

from gen.frames import ACK, FIN, PSH, SYN, TCP_MSS

Segment = namedtuple("Segment", "from_client flags payload")
HANDSHAKE = [Segment(True, SYN, b""), Segment(False, SYN | ACK, b""), Segment(True, ACK, b"")]
TEARDOWN = [Segment(True, FIN | ACK, b""), Segment(False, FIN | ACK, b""), Segment(True, ACK, b"")]
DELAYED_ACK_EVERY = 2


def chunks(payload):
    return [payload[start:start + TCP_MSS] for start in range(0, len(payload), TCP_MSS)]


def tcp_conversation(messages):
    segments = list(HANDSHAKE)
    unacked = {True: 0, False: 0}           # data segments each side has received but not acknowledged yet
    for from_client, payload in messages:
        pieces = chunks(payload)
        for index, piece in enumerate(pieces):
            segments.append(Segment(from_client, PSH | ACK if index == len(pieces) - 1 else ACK, piece))
            unacked[from_client] = 0        # every data segment carries an ACK of everything received
            receiver = not from_client
            unacked[receiver] += 1
            if unacked[receiver] == DELAYED_ACK_EVERY:
                segments.append(Segment(receiver, ACK, b""))
                unacked[receiver] = 0
    return segments + TEARDOWN


def udp_conversation(messages):
    return [Segment(from_client, 0, payload) for from_client, payload in messages]


def shadow(segments):
    """Same directions, flags and sizes with all-zero payloads, so no analyzer finds anything to parse."""
    return [segment._replace(payload=bytes(len(segment.payload))) for segment in segments]
