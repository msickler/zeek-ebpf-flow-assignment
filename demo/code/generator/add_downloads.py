#!/usr/bin/env python3
"""Add E long, high-volume download flows ("elephants": cleartext HTTP or TLS 1.3) to a mix pcap.

  add_downloads.py MIX.pcap OUT.pcap E SHARE [--kind http|tls13] [--place P] [--seed S]

Each elephant has its own client IP (10.99.0.k) and talks to its own server (10.200.3.(10+k)) on 443.
Elephant k starts at time k*D/(2E) (staggered, all active by half-time) and lasts to the end of the mix.
While active, each elephant sends SHARE x the mix's average packet rate (e.g. 0.10 = 10%).
Packets are spaced evenly in time and merged with the mix by timestamp.
"""
import argparse
import heapq
import os
import random
import struct
import sys


def read_pcap(path):
    with open(path, "rb") as f:
        data = f.read()
    hdr, recs, pos = data[:24], [], 24
    while pos + 16 <= len(data):
        sec, usec, incl, orig = struct.unpack("<IIII", data[pos:pos + 16])
        recs.append((sec * 1_000_000 + usec, data[pos + 16:pos + 16 + incl]))
        pos += 16 + incl
    return hdr, recs


def elephant_frames(gen, k, target_packets, rng, eth, kind="tls13", place=0):
    conv, tls_wire, flows, w = gen
    # --place P moves every elephant to other addresses (10.99.P.k+1 -> 10.200.(3+P).(10+k)), so the
    # fanout hash puts them on a different set of workers; P=0 keeps the original addresses.
    client_ip, server_ip = 0x0A630000 + (place << 8) + 1 + k, 0x0AC8000A + ((3 + place) << 8) + k
    port = 80 if kind == "http" else 443
    records = max(1, target_packets) * (1400 if kind == "http" else 1)
    for _ in range(3):  # calibrate size so the flow has about target_packets packets
        if kind == "http":
            segments = w.http(w.fixed(records))(0, rng).segments
        else:
            segments = conv.tcp_conversation(tls_wire.tls13_messages(rng, records))
        if abs(len(segments) - target_packets) <= max(5, target_packets // 100):
            break
        records = max(1, int(records * target_packets / len(segments)))
    ends = flows.Endpoints("tcp", client_ip, server_ip, 50000 + k, port)
    flow = flows.Flow(ends, segments, [rng.getrandbits(30), rng.getrandbits(30)], 0, "elephant")
    frames = []
    for i, seg in enumerate(segments):
        frames.append(flows.render(flow, seg, eth, (k * 7919 + i) & 0xFFFF))
        flow.index += 1
    return frames


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mix"); ap.add_argument("out"); ap.add_argument("E", type=int); ap.add_argument("share", type=float)
    ap.add_argument("--arnav", default=os.path.dirname(os.path.abspath(__file__)), help="folder holding gen/ (Arnav's generator)")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--kind", choices=["tls13", "http"], default="tls13")
    ap.add_argument("--place", type=int, default=0, help="address set for the elephants (0-200)")
    a = ap.parse_args()
    sys.path.insert(0, a.arnav)
    from gen import conversation as conv, flows  # noqa: E402
    from gen import tls as tls_wire  # noqa: E402
    from gen import workloads as w  # noqa: E402
    from gen.frames import eth_header  # noqa: E402

    hdr, mix = read_pcap(a.mix)
    t0, t1 = mix[0][0], mix[-1][0]
    dur = t1 - t0
    mix_pps = len(mix) / (dur / 1e6)
    rng = random.Random(a.seed)
    eth = mix[0][1][:14]  # reuse the mix's MACs/ethertype
    streams = [mix]
    for k in range(a.E):
        start = t0 + int(dur * k / (2 * a.E))
        pps = a.share * mix_pps
        target = max(10, int(pps * (t1 - start) / 1e6))
        frames = elephant_frames((conv, tls_wire, flows, w), k, target, rng, eth, a.kind, a.place)
        gap = (t1 - start) / len(frames)
        streams.append([(start + int(i * gap), fr) for i, fr in enumerate(frames)])
        print(f"elephant {k}: start={(start - t0) / 1e6:.1f}s packets={len(frames)} ~{pps:.0f} pps", file=sys.stderr)
    with open(a.out, "wb", buffering=1 << 22) as out:
        out.write(hdr)
        n = 0
        for ts, fr in heapq.merge(*streams, key=lambda r: r[0]):
            out.write(struct.pack("<IIII", ts // 1_000_000, ts % 1_000_000, len(fr), len(fr)))
            out.write(fr)
            n += 1
    print(f"mix: {len(mix)} pkts over {dur / 1e6:.1f}s ({mix_pps:.0f} pps); wrote {n} pkts to {a.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
