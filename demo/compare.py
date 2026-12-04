#!/usr/bin/env python3
"""Side-by-side table of trial.py runs: one row per run, plus which workers dropped packets.

  compare.py LABEL=DIR [LABEL=DIR ...]      DIR holds a summary.json
"""
import json
import os
import statistics
import sys

RST, BOLD, DIM, RED, GRN, YEL = "\033[0m", "\033[1m", "\033[2m", "\033[31m", "\033[32m", "\033[33m"


def per_second_busiest(d, n, pps):
    """x fair of the busiest worker in each second of the replay, from the workers' stats.log rows (the same
    numbers the live view shows). Seconds under half the offered rate (ramp-up, drain) are skipped."""
    per = {}
    for i in range(n):
        path, fields = os.path.join(d, f"w{i}", "stats.log"), None
        if not os.path.exists(path):
            return []
        for line in open(path):
            if line.startswith("#fields"):
                fields = line.rstrip("\n").split("\t")[1:]
            elif not line.startswith("#") and fields:
                r = dict(zip(fields, line.rstrip("\n").split("\t")))
                per.setdefault(int(float(r["ts"])), [0] * n)[i] += int(r.get("pkts_proc", 0) or 0)
    return [max(c) * n / sum(c) for c in per.values() if sum(c) >= 0.5 * pps]


def load(d):
    s = json.load(open(os.path.join(d, "summary.json")))
    n = s["workers"]
    drops = [w["pkts_dropped"] for w in s["per_worker"]]
    share = [x or 0 for x in s["pkt_share"]]
    return {
        # loss is clamped at 0: tiny negatives come from stats.log's last partial row
        "pps": s["pps_target"], "loss": max(0.0, 100 * (s["loss_total"] or 0)), "dropped": s["capture_dropped"],
        "sent": s["sent"], "drops": drops, "who": [i for i, d in enumerate(drops) if d > 0],
        "busiest": max(range(n), key=lambda i: share[i]), "xfair": max(share) * n,
        "split": s.get("affinity", {}).get("split_across_workers"), "steer": s["steer"],
        "nicmiss": s["nic"].get("rx_missed_errors", 0), "n": n,
        "per_sec": per_second_busiest(d, n, s["pps_target"]),
    }


def main():
    args = sys.argv[1:]
    runs = []
    for x in args:
        label, d = x.split("=", 1) if "=" in x else (os.path.basename(x.rstrip("/")), x)
        try:
            runs.append((label, load(d)))
        except (OSError, ValueError, KeyError) as e:
            print(f"{label}: no usable summary.json in {d} ({e})")
    if not runs:
        return 1
    w = max(len(l) for l, _ in runs)
    print(f"{BOLD}{'':<{w}}  {'':>8}  {'':>7}  {'':>9}  {'busiest worker (x fair share)':^37}{RST}")
    print(f"{BOLD}{'run':<{w}}  {'pps':>8}  {'loss':>7}  {'dropped':>9}  {'whole run':>14}  {'per second: median / max':>21}  "
          f"{'workers that dropped':<28}{'split flows':>11}{RST}")
    for label, r in runs:
        lc = RED if r["dropped"] or r["loss"] > 0.1 else GRN
        who = ", ".join(f"w{i} ({r['drops'][i]:,})" for i in r["who"]) or "none"
        ps = r["per_sec"]
        per_sec = f"{statistics.median(ps):.2f}x / {max(ps):.2f}x" if ps else "n/a"
        print(f"{label:<{w}}  {r['pps']:>8,}  {lc}{r['loss']:6.2f}%{RST}  {lc}{r['dropped']:>9,}{RST}  "
              f"{'w%d %.2fx' % (r['busiest'], r['xfair']):>14}  {per_sec:>21}  {lc}{len(r['who'])} of {r['n']}: {who:<20}{RST}"
              f"{'' if r['split'] is None else r['split']:>11}")
        if r["nicmiss"]:
            print(f"{YEL}  ^ NIC missed {r['nicmiss']:,} packets: that loss is the NIC, not Zeek{RST}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
