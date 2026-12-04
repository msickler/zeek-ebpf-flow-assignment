"""Ethernet/IPv4/TCP/UDP frame builders with real checksums over arbitrary payloads.

Header layouts, address constants and pcap structs come from gen_pcap.py. Its checksum shortcut assumes
all-zero payloads; here the payload is summed with int.from_bytes, using 2**16 == 1 (mod 0xFFFF).
"""
import struct

import gen_pcap

FIN, SYN, RST, PSH, ACK = gen_pcap.FIN, gen_pcap.SYN, gen_pcap.RST, gen_pcap.PSH, gen_pcap.ACK
MIN_FRAME, MAX_FRAME = gen_pcap.MIN_FRAME, gen_pcap.MAX_FRAME
IPH, TCPH, UDPH = gen_pcap.IPH, gen_pcap.TCPH, gen_pcap.UDPH
PSEUDO = struct.Struct("!IIHH")
TCP_MSS = MAX_FRAME - 14 - 20 - 20
UDP_MAX_PAYLOAD = MAX_FRAME - 14 - 20 - 8
PADDING = bytes(MIN_FRAME)


def eth_header(dst_mac, src_mac):
    return bytes.fromhex(dst_mac.replace(":", "")) + bytes.fromhex(src_mac.replace(":", "")) + b"\x08\x00"


def ones_sum(data):
    """Folded 16-bit ones-complement sum: 0 only for all-zero data, otherwise in [1, 0xFFFF]."""
    value = int.from_bytes(data + b"\x00" if len(data) & 1 else data, "big")
    residue = value % 0xFFFF
    return 0xFFFF if residue == 0 and value else residue


def ip_header(src, dst, proto, l4_len, ident):
    ip_len = 20 + l4_len
    checksum = ~ones_sum(IPH.pack(0x45, 0, ip_len, ident, 0x4000, 64, proto, 0, src, dst)) & 0xFFFF
    return IPH.pack(0x45, 0, ip_len, ident, 0x4000, 64, proto, checksum, src, dst)


def pad(frame):
    return frame + PADDING[:MIN_FRAME - len(frame)] if len(frame) < MIN_FRAME else frame


def tcp_frame(eth, src, dst, sport, dport, seq, ack, flags, payload, ident):
    if len(payload) > TCP_MSS:
        raise ValueError(f"TCP payload {len(payload)} B exceeds MSS {TCP_MSS} B")
    tcp_len = 20 + len(payload)
    unsummed = TCPH.pack(sport, dport, seq, ack, 0x50, flags, 65535, 0, 0)
    checksum = ~ones_sum(PSEUDO.pack(src, dst, 6, tcp_len) + unsummed + payload) & 0xFFFF
    tcp = TCPH.pack(sport, dport, seq, ack, 0x50, flags, 65535, checksum, 0)
    return pad(eth + ip_header(src, dst, 6, tcp_len, ident) + tcp + payload)


def udp_frame(eth, src, dst, sport, dport, payload, ident):
    if len(payload) > UDP_MAX_PAYLOAD:
        raise ValueError(f"UDP payload {len(payload)} B exceeds {UDP_MAX_PAYLOAD} B")
    udp_len = 8 + len(payload)
    unsummed = UDPH.pack(sport, dport, udp_len, 0)
    # A computed 0 is sent as 0xFFFF: 0 on the wire means "no checksum" for UDP.
    checksum = (~ones_sum(PSEUDO.pack(src, dst, 17, udp_len) + unsummed + payload) & 0xFFFF) or 0xFFFF
    return pad(eth + ip_header(src, dst, 17, udp_len, ident) + UDPH.pack(sport, dport, udp_len, checksum) + payload)
