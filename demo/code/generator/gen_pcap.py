#!/usr/bin/env python3
"""
gen_pcap.py - synthetic pcap generator for Zeek profiling (size / rate / churn).

Pure Python (no numpy/scapy), so it also runs under PyPy for ~5-10x speedup.

Model
-----
* A flow is TCP (SYN, SYN/ACK, ACK, N data pkts alternating direction, teardown)
  or UDP (N data pkts alternating direction).
* The scheduler keeps exactly --concurrency flows "active" and emits one packet
  from one of them at a time. When a flow finishes, a fresh flow (new 5-tuple)
  takes its slot. So:
      concurrency (generator-side) = W
      flows per packet             = 1 / pkts_per_flow   (churn = pps / ppf)
* Initial flows get a random start delay in [0, ppf) rounds, so flow phases are
  staggered (steady churn instead of synchronized waves of SYNs).
* All flows terminate inside the file ("closed unit"), except teardown none/syn
  where Zeek must expire them by timeout.
* Payload is all zeros, which contributes 0 to the ones-complement sum, so real
  IP/TCP/UDP checksums are cheap to compute. Zeek will NOT see bad checksums.
* Control packets (SYN/ACK/FIN/RST) are always minimum-size (60 B). Only data
  packets take --frame-size. Frame sizes exclude the 4-byte FCS
  (60 B in the pcap == 64 B on the wire, 1514 == 1518).
"""
import argparse, fnmatch, json, os, random, struct, sys, time
from concurrent.futures import ProcessPoolExecutor

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10
MIN_FRAME, MAX_FRAME = 60, 1514
ZEROS = bytes(MAX_FRAME)
IMIX = [60] * 7 + [590] * 4 + [1514]          # 7:4:1 of 64/594/1518 on the wire

PCAP_HDR = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
REC = struct.Struct("<IIII")
IPH = struct.Struct("!BBHHHBBHII")
TCPH = struct.Struct("!HHIIBBHHH")
UDPH = struct.Struct("!HHHH")

SERVER_IP = 0x0AC80001            # 10.200.0.1
CLIENT_BASE = 0x0A000001          # 10.0.0.1 and up
SERVER_PORT = 9000                # no Zeek analyzer on this port
SPORT_BASE, SPORT_SPAN = 1024, 64000
# UDP client ports: Zeek flips originator/responder and runs protocol analyzers (tunnel decoders etc.) when a UDP
# flow's *source* port is one it has an analyzer for. A 1024-65023 range hit ~14 such ports (112 flipped flows seen
# in validation), so UDP stays in 40000-48999, which has no known analyzer ports. TCP is unaffected (SYN decides).
UDP_SPORT_BASE, UDP_SPORT_SPAN = 40000, 9000
TCP_TAIL = {"fin": 3, "rst": 1, "none": 0}
EXPECTED_STATE = {("tcp", "fin"): "SF", ("tcp", "rst"): "RSTO",
                  ("tcp", "none"): "S1", ("tcp", "syn"): "S0", ("udp", None): "SF"}


def fold(s):
    s = (s & 0xFFFF) + (s >> 16)
    return (s & 0xFFFF) + (s >> 16)


def ip_static(src, dst, proto):
    return (0x4500 + 0x4000 + ((64 << 8) | proto) + (src >> 16) + (src & 0xFFFF)
            + (dst >> 16) + (dst & 0xFFFF))


def l4_static(src, dst, proto, sp, dp, extra):
    return (src >> 16) + (src & 0xFFFF) + (dst >> 16) + (dst & 0xFFFF) + proto + sp + dp + extra


class Flow:
    __slots__ = ("i", "n", "delay", "addr", "ip_st", "l4_st", "seq")


class Gen:
    def __init__(self, a):
        self.proto = a.proto
        self.teardown = a.teardown if a.proto == "tcp" else None
        self.pnum = 6 if a.proto == "tcp" else 17
        self.fixed_frame = None if a.frame_size == "imix" else int(a.frame_size)
        self.ppf = 1 if self.teardown == "syn" else a.pkts_per_flow
        self.D = 0
        if self.proto == "tcp" and self.teardown != "syn":
            self.D = self.ppf - 3 - TCP_TAIL[self.teardown]
            if self.D < 0:
                sys.exit(f"--pkts-per-flow {self.ppf} too small for teardown "
                         f"'{self.teardown}' (min {3 + TCP_TAIL[self.teardown]})")
        self.n = self.ppf
        self.W = a.concurrency
        self.eth = bytes.fromhex(a.dst_mac.replace(":", "")) + \
            bytes.fromhex(a.src_mac.replace(":", "")) + b"\x08\x00"
        self.ident = 0
        self.nflows = 0
        self.ndata = 0
        self.rnd = random.Random(a.seed)

    # ---- flows ------------------------------------------------------------
    def new_flow(self, delay):
        n = self.nflows
        self.nflows += 1
        pbase, pspan = (UDP_SPORT_BASE, UDP_SPORT_SPAN) if self.proto == "udp" else (SPORT_BASE, SPORT_SPAN)
        cip = CLIENT_BASE + n // pspan
        sp = pbase + n % pspan
        p = self.pnum
        win = 65535 if p == 6 else 0
        f = Flow()
        f.i, f.n, f.delay = 0, self.n, delay
        f.addr = ((cip, SERVER_IP, sp, SERVER_PORT), (SERVER_IP, cip, SERVER_PORT, sp))
        f.ip_st = (ip_static(cip, SERVER_IP, p), ip_static(SERVER_IP, cip, p))
        f.l4_st = (l4_static(cip, SERVER_IP, p, sp, SERVER_PORT, win),
                   l4_static(SERVER_IP, cip, p, SERVER_PORT, sp, win))
        # Initial sequence numbers stay below 2^30. Zeek logs window_recision for flows whose seq + window
        # straddles 2^31 (found in validation), and a full 32-bit range would also risk the 2^32 wrap.
        f.seq = [self.rnd.getrandbits(30), self.rnd.getrandbits(30)]
        return f

    # ---- packet builders --------------------------------------------------
    def data_len(self, hdr):
        """Payload bytes so the whole frame is exactly the requested size. hdr = IP + L4 header bytes
        (40 for TCP, 28 for UDP); the 14-byte Ethernet header is subtracted here."""
        if self.fixed_frame is not None:
            frame = self.fixed_frame
        else:
            frame = IMIX[self.ndata % 12]
        self.ndata += 1
        return frame - 14 - hdr

    def tcp_pkt(self, f, d, flags, plen):
        seq = f.seq[d]
        ack = f.seq[d ^ 1] if flags & ACK else 0
        tlen = 20 + plen
        iplen = 20 + tlen
        self.ident = ident = (self.ident + 1) & 0xFFFF
        ipc = ~fold(f.ip_st[d] + iplen + ident) & 0xFFFF
        l4c = ~fold(f.l4_st[d] + tlen + (seq >> 16) + (seq & 0xFFFF)
                    + (ack >> 16) + (ack & 0xFFFF) + 0x5000 + flags) & 0xFFFF
        sip, dip, sp, dp = f.addr[d]
        pkt = (self.eth + IPH.pack(0x45, 0, iplen, ident, 0x4000, 64, 6, ipc, sip, dip)
               + TCPH.pack(sp, dp, seq, ack, 0x50, flags, 65535, l4c, 0))
        if plen:
            pkt += ZEROS[:plen]
        if len(pkt) < MIN_FRAME:
            pkt += ZEROS[:MIN_FRAME - len(pkt)]
        f.seq[d] = (seq + plen + (1 if flags & (SYN | FIN) else 0)) & 0xFFFFFFFF
        return pkt

    def udp_pkt(self, f, d, plen):
        ulen = 8 + plen
        iplen = 20 + ulen
        self.ident = ident = (self.ident + 1) & 0xFFFF
        ipc = ~fold(f.ip_st[d] + iplen + ident) & 0xFFFF
        l4c = ~fold(f.l4_st[d] + 2 * ulen) & 0xFFFF or 0xFFFF
        sip, dip, sp, dp = f.addr[d]
        pkt = (self.eth + IPH.pack(0x45, 0, iplen, ident, 0x4000, 64, 17, ipc, sip, dip)
               + UDPH.pack(sp, dp, ulen, l4c) + ZEROS[:plen])
        if len(pkt) < MIN_FRAME:
            pkt += ZEROS[:MIN_FRAME - len(pkt)]
        return pkt

    def next_pkt(self, f):
        i = f.i
        f.i += 1
        if self.proto == "udp":
            return self.udp_pkt(f, i & 1, self.data_len(28))
        if self.teardown == "syn":
            return self.tcp_pkt(f, 0, SYN, 0)
        if i == 0:
            return self.tcp_pkt(f, 0, SYN, 0)
        if i == 1:
            return self.tcp_pkt(f, 1, SYN | ACK, 0)
        if i == 2:
            return self.tcp_pkt(f, 0, ACK, 0)
        j = i - 3
        if j < self.D:
            return self.tcp_pkt(f, j & 1, PSH | ACK, self.data_len(40))
        k = j - self.D
        if self.teardown == "fin":
            return self.tcp_pkt(f, (0, 1, 0)[k], (FIN | ACK, FIN | ACK, ACK)[k], 0)
        return self.tcp_pkt(f, 0, RST | ACK, 0)          # rst


def generate(a):
    g = Gen(a)
    rr = a.order == "rr"
    t0 = time.time()
    step_ns = 1_000_000_000 // a.nominal_pps
    max_bytes = a.max_bytes or float("inf")
    npk = nbytes = maxlen = 0
    edge = min(a.packets, g.W * g.n)
    if a.packets < 5 * g.W * g.n:
        print(f"WARNING: --packets {a.packets} < 5 x W x pkts/flow "
              f"({5 * g.W * g.n}); ramp/drain edges (~{edge} pkts) will dominate",
              file=sys.stderr)
    active = [g.new_flow(g.rnd.randrange(g.n) if g.n > 1 else 0) for _ in range(g.W)]
    stopping = False
    pos = -1
    rnd = g.rnd
    with open(a.out, "wb", buffering=1 << 22) as out:
        out.write(PCAP_HDR)
        while active:
            if rr:
                pos += 1
                if pos >= len(active):
                    pos = 0
            else:
                pos = rnd.randrange(len(active))
            f = active[pos]
            if f.delay:
                f.delay -= 1
                continue
            pkt = g.next_pkt(f)
            ts_us = npk * step_ns // 1000
            out.write(REC.pack(ts_us // 1_000_000, ts_us % 1_000_000, len(pkt), len(pkt)))
            out.write(pkt)
            npk += 1
            nbytes += len(pkt)
            if len(pkt) > maxlen:
                maxlen = len(pkt)
            if f.i >= f.n:
                if stopping:
                    last = active.pop()
                    if pos < len(active):
                        active[pos] = last
                    pos -= 1
                else:
                    active[pos] = g.new_flow(0)
            if not stopping and (npk >= a.packets or nbytes >= max_bytes):
                stopping = True
    meta = dict(
        pcap=os.path.basename(a.out), proto=a.proto, teardown=g.teardown,
        frame_size=a.frame_size, pkts_per_flow=g.n, concurrency=g.W, order=a.order,
        packets=npk, bytes=nbytes, flows=g.nflows, avg_frame=round(nbytes / npk, 1), max_frame=maxlen,
        nominal_pps=a.nominal_pps, nominal_duration_s=round(npk / a.nominal_pps, 3),
        edge_packets_est=edge, expected_conn_state=EXPECTED_STATE[(a.proto, g.teardown)],
        dst_mac=a.dst_mac, src_mac=a.src_mac, seed=a.seed,
        gen_seconds=round(time.time() - t0, 1))
    with open(a.out + ".json", "w") as fh:
        json.dump(meta, fh, indent=2)
    print(f"{meta['pcap']}: {npk} pkts, {g.nflows} flows, {nbytes / 1e6:.0f} MB, "
          f"avg {meta['avg_frame']} B, {meta['gen_seconds']} s", flush=True)
    return meta


# --------------------------------------------------------------------------
def presets(scale):
    base = dict(proto="tcp", frame_size="512", pkts_per_flow=100, concurrency=1000,
                teardown="fin", packets=2_000_000, max_bytes=2_500_000_000, order="rr")
    churn = dict(base, frame_size="60", pkts_per_flow=10, concurrency=10000,
                 packets=5_000_000, max_bytes=0)
    jobs = {}
    for fs in ["60", "128", "256", "512", "1024", "1514", "imix"]:          # exp 1
        jobs[f"size_{fs}"] = dict(base, frame_size=fs)
    jobs["rate_base"] = dict(base, packets=4_000_000, max_bytes=3_000_000_000)   # exp 2
    for ppf in [6, 10, 20, 100, 1000]:                                      # exp 3a
        jobs[f"churn_ppf{ppf}"] = dict(churn, pkts_per_flow=ppf, concurrency=1000)
    for w in [10_000, 100_000, 1_000_000]:                                  # exp 3b (W=1000 is churn_ppf10)
        jobs[f"churn_w{w}"] = dict(churn, concurrency=w, packets=max(5_000_000, 50 * w))
    jobs["churn_td_rst"] = dict(churn, teardown="rst")                      # exp 3c (fin = churn_w10000)
    jobs["churn_td_none"] = dict(churn, teardown="none")
    jobs["churn_td_syn"] = dict(churn, teardown="syn")
    jobs["churn_udp"] = dict(churn, proto="udp")
    for kw in jobs.values():
        kw["packets"] = int(kw["packets"] * scale)
        kw["max_bytes"] = int(kw["max_bytes"] * scale)
    return jobs


def run_job(kw):
    return generate(argparse.Namespace(**kw))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("--dst-mac", required=True, help="receiver NIC MAC (all packets use it)")
        p.add_argument("--src-mac", default="02:00:00:00:00:01", help="generator NIC MAC (use the real one)")
        p.add_argument("--nominal-pps", type=int, default=100_000, help="pcap timestamp spacing")
        p.add_argument("--seed", type=int, default=1)

    g = sub.add_parser("gen", help="generate one pcap")
    common(g)
    g.add_argument("--out", required=True)
    g.add_argument("--proto", choices=["tcp", "udp"], default="tcp")
    g.add_argument("--frame-size", default="512", help="60..1514 (no FCS) or 'imix'")
    g.add_argument("--pkts-per-flow", type=int, default=100, help="total pkts/flow incl. handshake+teardown")
    g.add_argument("--concurrency", type=int, default=1000)
    g.add_argument("--teardown", choices=["fin", "rst", "none", "syn"], default="fin")
    g.add_argument("--packets", type=int, default=2_000_000, help="stop starting flows after this many pkts")
    g.add_argument("--max-bytes", type=int, default=0)
    g.add_argument("--order", choices=["rr", "random"], default="rr")

    s = sub.add_parser("suite", help="generate all experiment pcaps")
    common(s)
    s.add_argument("--out-dir", required=True)
    s.add_argument("--only", default="*", help="glob on preset names, e.g. 'churn_*'")
    s.add_argument("--jobs", type=int, default=1)
    s.add_argument("--scale", type=float, default=1.0, help="shrink packet counts for dry runs")
    s.add_argument("--list", action="store_true")
    a = ap.parse_args()

    if a.cmd == "gen":
        if not (a.frame_size == "imix" or MIN_FRAME <= int(a.frame_size) <= MAX_FRAME):
            sys.exit(f"--frame-size must be {MIN_FRAME}..{MAX_FRAME} or imix")
        generate(a)
        return
    jobs = {k: v for k, v in presets(a.scale).items() if fnmatch.fnmatch(k, a.only)}
    if a.list:
        for k, v in jobs.items():
            print(k, v)
        return
    os.makedirs(a.out_dir, exist_ok=True)
    kws = [dict(v, out=os.path.join(a.out_dir, k + ".pcap"), dst_mac=a.dst_mac,
                src_mac=a.src_mac, nominal_pps=a.nominal_pps, seed=a.seed)
           for k, v in jobs.items()]
    with ProcessPoolExecutor(a.jobs) as ex:
        list(ex.map(run_job, kws))


if __name__ == "__main__":
    main()
