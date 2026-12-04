"""Write one pcap by interleaving W concurrent flows round-robin, as gen_pcap.py does.

Exactly `concurrency` flows are active; each visit emits one packet of one flow, and a finished flow is replaced by a
new one drawn from `next_plan(flow_number, rng)`. Initial flows wait a random number of rounds in [0, flow length) so
phases are staggered. After `packets` packets no new flows start and the active ones drain, so every flow in the
file is complete. Timestamps are spaced at `nominal_pps` (tcpreplay --pps overrides them).

A plan's `logs` and `weirds` are added per flow; its `once` entries (log, identity, threshold) model logs Zeek
deduplicates: each identity seen at least `threshold` times in the file adds one line to that log.
"""
from collections import Counter, defaultdict, namedtuple

import gen_pcap
from gen.flows import Endpoints, Flow, client_endpoint, render

FlowPlan = namedtuple("FlowPlan", "kind transport server_ip server_port segments logs weirds once", defaults=((),))


def generate(out_path, next_plan, concurrency, packets, eth, rng, nominal_pps):
    kinds = defaultdict(lambda: {"flows": 0, "packets": 0, "bytes": 0})
    logs, weirds, once, flow_packets = Counter(), Counter(), Counter(), []
    flow_count = 0

    def new_flow(initial):
        nonlocal flow_count
        plan = next_plan(flow_count, rng)
        client_ip, client_port = client_endpoint(flow_count, plan.transport)
        flow_count += 1
        # ISNs stay below 2**30, as in gen_pcap.py (avoids window_recision near 2**31 and the 2**32 wrap).
        seqs = [rng.getrandbits(30), rng.getrandbits(30)] if plan.transport == "tcp" else None
        delay = rng.randrange(len(plan.segments)) if initial else 0
        kinds[plan.kind]["flows"] += 1
        logs.update(plan.logs)
        weirds.update(plan.weirds)
        once.update(plan.once)
        ends = Endpoints(plan.transport, client_ip, plan.server_ip, client_port, plan.server_port)
        return Flow(ends, plan.segments, seqs, delay, plan.kind)

    step_ns = 1_000_000_000 // nominal_pps
    active = [new_flow(True) for _ in range(concurrency)]
    position, emitted, total_bytes, max_frame, ident, stopping = -1, 0, 0, 0, 0, False
    with open(out_path, "wb", buffering=1 << 22) as out:
        out.write(gen_pcap.PCAP_HDR)
        while active:
            position = position + 1 if position + 1 < len(active) else 0
            flow = active[position]
            if flow.delay:
                flow.delay -= 1
                continue
            ident = (ident + 1) & 0xFFFF
            frame = render(flow, flow.segments[flow.index], eth, ident)
            flow.index += 1
            ts_us = emitted * step_ns // 1000
            out.write(gen_pcap.REC.pack(ts_us // 1_000_000, ts_us % 1_000_000, len(frame), len(frame)))
            out.write(frame)
            emitted += 1
            total_bytes += len(frame)
            max_frame = max(max_frame, len(frame))
            kind_stats = kinds[flow.kind]
            kind_stats["packets"] += 1
            kind_stats["bytes"] += len(frame)
            if flow.index >= len(flow.segments):
                flow_packets.append(len(flow.segments))
                if stopping:
                    last = active.pop()
                    if position < len(active):
                        active[position] = last
                    position -= 1
                else:
                    active[position] = new_flow(False)
            if not stopping and emitted >= packets:
                stopping = True
    logs.update(log for (log, _, threshold), seen in once.items() if seen >= threshold)
    return {"packets": emitted, "bytes": total_bytes, "flows": flow_count, "max_frame": max_frame,
            "flow_packets": flow_packets, "kinds": dict(kinds), "logs": dict(logs), "weirds": dict(weirds)}
