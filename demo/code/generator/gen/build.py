"""Build one preset into NAME.pcap plus the NAME.pcap.json sidecar.

The sidecar keeps every key the harness reads (pkts_per_flow is the realized mean) and adds per-kind load, the
packets-per-flow distribution and the expected Zeek log effects of one pass. It holds no timing data, so the same options give byte-identical files.
"""
import json
import os
import random

from gen import presets, sizes
from gen.frames import eth_header
from gen.scheduler import generate


def describe(name, preset, stats, seed, dst_mac, src_mac, nominal_pps):
    return {"pcap": name + ".pcap", "preset": name, "params": preset.params,
            "pkts_per_flow": stats["packets"] / stats["flows"], "concurrency": presets.CONCURRENCY,
            "flows": stats["flows"], "packets": stats["packets"], "bytes": stats["bytes"],
            "avg_frame": round(stats["bytes"] / stats["packets"], 1), "max_frame": stats["max_frame"],
            "nominal_pps": nominal_pps, "nominal_duration_s": round(stats["packets"] / nominal_pps, 3),
            "expected_conn_state": "SF", "kinds": stats["kinds"], "flow_packets": sizes.summarize(stats["flow_packets"]),
            "expected_logs": stats["logs"], "expected_weirds": stats["weirds"],
            "dst_mac": dst_mac, "src_mac": src_mac, "seed": seed}


def build(name, out_dir, scale, seed, dst_mac, src_mac, nominal_pps):
    preset = presets.presets(scale)[name]
    pcap_path = os.path.join(out_dir, name + ".pcap")
    stats = generate(pcap_path, preset.workload, presets.CONCURRENCY, preset.packets, eth_header(dst_mac, src_mac),
                     random.Random(seed), nominal_pps)
    meta = describe(name, preset, stats, seed, dst_mac, src_mac, nominal_pps)
    with open(pcap_path + ".json", "w") as fh:
        json.dump(meta, fh, indent=2)
    return meta
