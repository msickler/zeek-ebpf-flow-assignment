#!/usr/bin/env python3
"""Flow steering for N Zeek workers in one AF_PACKET fanout group, with an eBPF fanout program.

Run as root BEFORE the Zeek workers start (they must use redef AF_Packet::fanout_mode = AF_Packet::FANOUT_EBPF):
  sudo python3 steer.py --iface eno2 --fanout-id 23 --workers 8 --policy cost --ready /tmp/steer.ready

This process joins the fanout group first (slot 0, never chosen) and attaches the program to the group;
Zeek's N sockets then join as slots 1..N. The program returns 1 + worker for each packet.

Policies (all keep every packet of a flow, in both directions, on one worker; only a flow's first packet
is placed, and the choice is remembered in an LRU flow table):
  hash  symmetric 5-tuple hash mod N, like stock FANOUT_HASH (baseline / overhead check)
  cost  a new flow goes to the worker with the least recent estimated work, out of all N
  p2c   "power of two choices": two workers are picked by two independent hashes of the flow, and the new
        flow goes to whichever has less recent estimated work. Keeps hashing's randomness (so new flows stay
        spread out) and only steers away from a worker that is actually busier.
Estimated work = per-packet + per-new-flow cost by protocol (from the port), charged in the kernel as packets
arrive. Packets of --big-bytes or more (full-size data packets: downloads, not handshakes) can have their own
per-packet cost per protocol, e.g. --cost tls_big=8000:0, because Zeek cannot read encrypted payload and bulk
TLS data is cheaper for it than bulk HTTP data. Unset big costs equal the protocol's normal per-packet cost. This process decays the totals every --decay-ms so the score tracks recent load. A new flow's cost is
charged when it is placed, so a burst of new flows cannot all pile onto one worker.
Writes one JSON line per second to --log: per-worker totals of packets, new flows and estimated cost, and
packets and new flows per worker per protocol class (dns, tls, http, ssh, raw), for fitting real costs.
"""
import argparse, ctypes as ct, json, os, signal, socket, struct, sys, time
from bcc import BPF

# Per-protocol cost in ns: (per packet, per new flow). Defaults from our profiling of Zeek per protocol
# (DNS 37+123 us, TLS 4+368..1574 us, SSH 3.9+519 us, raw 4+83 us, HTTP ~788 us/flow); HTTP per packet is
# set from our runs (HTTP body packets cost about as much as an average mix packet, ~30 us).
CLASSES = ["dns", "tls", "http", "ssh", "raw"]
DEFAULT_COST = {"dns": (37000, 123000), "tls": (4000, 900000), "http": (30000, 788000),
                "ssh": (3900, 519000), "raw": (4000, 83000)}

PROG = r"""
#include <uapi/linux/bpf.h>
#include <uapi/linux/if_ether.h>
#include <uapi/linux/in.h>

struct fkey { u32 a; u32 b; u16 pa; u16 pb; u32 proto; };
BPF_TABLE("lru_hash", struct fkey, u32, flows, 4194304);
BPF_ARRAY(cfg, u32, 2);          // [0] workers, [1] policy (0 hash, 1 cost, 2 p2c)
BPF_ARRAY(pcost, u64, 10);       // per-packet cost by class; [5 + class] for packets of BIG_BYTES or more
BPF_ARRAY(fcost, u64, 5);        // per-new-flow cost by class
BPF_ARRAY(load, u64, 16);        // decayed recent cost per worker (user space decays it)
BPF_ARRAY(tot_cost, u64, 16);
BPF_ARRAY(tot_pkts, u64, 16);
BPF_ARRAY(tot_flows, u64, 16);
BPF_ARRAY(cls_pkts, u64, 80);    // [worker * 5 + class]
BPF_ARRAY(cls_flows, u64, 80);

static __always_inline void add(void *map_lookup_result, u64 v) {
    if (map_lookup_result) __sync_fetch_and_add((u64 *)map_lookup_result, v);
}

// Packets the program can't place by flow (not IPv4, or a header it can't read) go to worker 0 (slot 1). Count them
// there too, as class raw, so steer.log's per-worker packets still match what each Zeek worker captures.
static __always_inline int to_worker0(void) {
    u32 w0 = 0, raw0 = 4;   // worker 0; cls_pkts index worker 0 * 5 + class raw (4)
    add(tot_pkts.lookup(&w0), 1);
    add(cls_pkts.lookup(&raw0), 1);
    return 1;
}

int steer(struct __sk_buff *skb) {
    u32 z = 0, one = 1;
    u32 *np = cfg.lookup(&z), *pp = cfg.lookup(&one);
    if (!np || !pp || *np == 0 || *np > 16) return to_worker0();
    u32 n = *np;
    if (skb->protocol != htons(ETH_P_IP)) return to_worker0();
    u8 b0;
    int off = 0;                                   // fanout runs with data at the IP header; allow L2 too
    if (bpf_skb_load_bytes(skb, 0, &b0, 1) < 0) return to_worker0();
    if ((b0 >> 4) != 4 || (b0 & 0xf) < 5) {
        off = 14;
        if (bpf_skb_load_bytes(skb, off, &b0, 1) < 0) return to_worker0();
    }
    u32 ihl = (b0 & 0xf) * 4;
    u8 proto;
    u32 sa, da;
    u16 sp = 0, dp = 0;
    if (bpf_skb_load_bytes(skb, off + 9, &proto, 1) < 0) return to_worker0();
    if (bpf_skb_load_bytes(skb, off + 12, &sa, 4) < 0) return to_worker0();
    if (bpf_skb_load_bytes(skb, off + 16, &da, 4) < 0) return to_worker0();
    if (proto == IPPROTO_TCP || proto == IPPROTO_UDP) {
        u32 ports;
        if (bpf_skb_load_bytes(skb, off + ihl, &ports, 4) == 0) {
            sp = ntohs((u16)(ports & 0xffff));
            dp = ntohs((u16)(ports >> 16));
        }
    }
    struct fkey k = {};
    if (sa < da || (sa == da && sp <= dp)) { k.a = sa; k.b = da; k.pa = sp; k.pb = dp; }
    else { k.a = da; k.b = sa; k.pa = dp; k.pb = sp; }
    k.proto = proto;

    u32 cls = 4;
    if (sp == 53 || dp == 53) cls = 0;
    else if (sp == 443 || dp == 443) cls = 1;
    else if (sp == 80 || dp == 80) cls = 2;
    else if (sp == 22 || dp == 22) cls = 3;
    u32 pci = cls + (skb->len >= BIG_BYTES ? 5 : 0);
    u64 *pc = pcost.lookup(&pci), *fc = fcost.lookup(&cls);
    u64 pkt_cost = pc ? *pc : 0, flow_cost = fc ? *fc : 0;

    u32 w;
    u32 *wp = flows.lookup(&k);
    if (wp) {
        w = *wp;
        flow_cost = 0;
    } else {
        u32 h = k.a * 2654435761u ^ k.b * 2246822519u ^ (((u32)k.pa << 16) | k.pb) * 3266489917u ^ k.proto;
        h ^= h >> 16; h *= 0x7feb352d; h ^= h >> 15;
        if (*pp == 0) {
            w = h % n;
        } else if (*pp == 2) {
            u32 g = h * 0x846ca68bu; g ^= g >> 16; g *= 0x7feb352d; g ^= g >> 13;
            u32 w1 = h % n, w2 = g % n;
            if (w2 == w1) w2 = (w1 + 1) % n;
            u64 *l1 = load.lookup(&w1), *l2 = load.lookup(&w2);
            w = (l1 && l2 && *l2 < *l1) ? w2 : w1;
        } else {
            u64 best = (u64)-1;
            w = 0;
            #pragma unroll
            for (u32 i = 0; i < 16; i++) {
                if (i < n) {
                    u32 j = i;
                    u64 *l = load.lookup(&j);
                    if (l && *l < best) { best = *l; w = i; }
                }
            }
        }
        if (w >= n) w = 0;
        flows.update(&k, &w);
        add(tot_flows.lookup(&w), 1);
        u32 ci = w * 5 + cls;
        add(cls_flows.lookup(&ci), 1);
    }
    if (w >= n) w = 0;
    u32 cj = w * 5 + cls;
    add(cls_pkts.lookup(&cj), 1);
    u64 c = pkt_cost + flow_cost;
    add(load.lookup(&w), c);
    add(tot_cost.lookup(&w), c);
    add(tot_pkts.lookup(&w), 1);
    return w + 1;
}
"""

SOL_PACKET, PACKET_FANOUT, PACKET_FANOUT_DATA, PACKET_FANOUT_EBPF = 263, 18, 22, 7
ETH_P_ALL = 0x0003


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", required=True); ap.add_argument("--fanout-id", type=int, default=23)
    ap.add_argument("--workers", type=int, required=True)
    ap.add_argument("--policy", choices=["hash", "cost", "p2c"], required=True)
    ap.add_argument("--decay-ms", type=float, default=20.0, help="decay period of the load score")
    ap.add_argument("--decay", type=float, default=0.8, help="load *= decay every period")
    ap.add_argument("--cost", default="", help="override, e.g. http=30000:788000,tls_big=8000:0 (ns per packet:"
                    " ns per new flow; *_big sets only the per-packet cost of big packets)")
    ap.add_argument("--big-bytes", type=int, default=1000, help="IP length at which a packet counts as big")
    ap.add_argument("--ready", required=True); ap.add_argument("--log", default=None)
    a = ap.parse_args()

    cost = dict(DEFAULT_COST)
    big = {}
    for item in filter(None, a.cost.split(",")):
        name, v = item.split("="); p, f = v.split(":")
        if name.endswith("_big"):
            big[name[:-4]] = int(p)
        else:
            cost[name] = (int(p), int(f))

    b = BPF(text=PROG.replace("BIG_BYTES", str(a.big_bytes)))
    fn = b.load_func("steer", BPF.SOCKET_FILTER)
    b["cfg"][ct.c_int(0)] = ct.c_uint(a.workers)
    b["cfg"][ct.c_int(1)] = ct.c_uint({"hash": 0, "cost": 1, "p2c": 2}[a.policy])
    for i, c in enumerate(CLASSES):
        b["pcost"][ct.c_int(i)] = ct.c_ulonglong(cost[c][0])
        b["pcost"][ct.c_int(5 + i)] = ct.c_ulonglong(big.get(c, cost[c][0]))
        b["fcost"][ct.c_int(i)] = ct.c_ulonglong(cost[c][1])

    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    s.bind((a.iface, ETH_P_ALL))
    s.setsockopt(SOL_PACKET, PACKET_FANOUT, (a.fanout_id & 0xffff) | (PACKET_FANOUT_EBPF << 16))
    s.setsockopt(SOL_PACKET, PACKET_FANOUT_DATA, struct.pack("i", fn.fd))
    open(a.ready, "w").write(str(os.getpid()))

    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    load, period = b["load"], a.decay_ms / 1000.0
    log = open(a.log, "a") if a.log else None
    next_log = time.time() + 1
    while not stop:
        time.sleep(period)
        for i in range(a.workers):
            k = ct.c_int(i)
            load[k] = ct.c_ulonglong(int(load[k].value * a.decay))
        if log and time.time() >= next_log:
            next_log += 1
            row = lambda m: [b[m][ct.c_int(i)].value for i in range(a.workers)]
            per_class = lambda m: [[b[m][ct.c_int(i * 5 + c)].value for c in range(5)] for i in range(a.workers)]
            log.write(json.dumps({"t": round(time.time(), 2), "pkts": row("tot_pkts"), "flows": row("tot_flows"),
                                  "cost_ms": [c // 1000000 for c in row("tot_cost")],
                                  "class_pkts": per_class("cls_pkts"), "class_flows": per_class("cls_flows"),
                                  "classes": CLASSES}) + "\n")
            log.flush()
    s.close()


if __name__ == "__main__":
    main()
