#!/usr/bin/env python3
"""Correctness checks for a run directory written by start.sh (IPv4 traffic). Exit code 0 if every check passes.

  check.py RUN [--ebpf] [--sent N] [--compare OTHER_RUN] [--tolerance F]

  1. split      no connection appears in more than one worker's conn.log (flow affinity)
  2. steering   for each worker, packets steer.py's program sent to it (steer.log) = packets that Zeek worker
                captured (stats.log: pkts_proc + pkts_dropped). Shows that the program's choice is the worker
                that receives the packet (slot i+1 = worker i) and that no packet goes elsewhere. eBPF runs only:
                with --ebpf (the run used steer.py) a missing or empty steer.log fails; without it, the check is
                skipped when there is no steer.log (a stock run).
  3. sent       with --sent N (packets replayed): the program saw all N and Zeek processed all N, none dropped
  4. compare    with --compare REF_RUN (test.sh uses one stock worker, which sees all the traffic): both runs
                logged the same connections, each with the same packets, IP bytes and missed bytes, so steering
                lost, merged, invented or truncated none
--tolerance F allows a mismatch of F x total packets in checks 2 and 3 (default 0: exact).
If RUN/replay.start exists (test.sh writes it), stats.log rows from before that time are ignored: while a Zeek worker
starts up, its capture socket can count a few packets that never went through the fanout group (not test traffic).
The conn.log / stats.log parsing is demo/code/trial.py's affinity_check and parse_stats_log.
"""
import argparse
import glob
import json
import os
import sys


COUNTS = ("orig_pkts", "resp_pkts", "orig_ip_bytes", "resp_ip_bytes", "missed_bytes")


def conn_keys(out, workers):
    """({connection: set of workers whose conn.log has it}, {connection: [packets, IP bytes, missed bytes]}).
    The key is direction-independent: both endpoints, sorted, plus the protocol (trial.py's affinity_check)."""
    seen, totals = {}, {}
    for i in range(workers):
        path = os.path.join(out, f"w{i}", "conn.log")
        if not os.path.exists(path):
            continue
        idx = None
        for line in open(path):
            if line.startswith("#fields"):
                cols = line.rstrip("\n").split("\t")[1:]
                idx = [cols.index(c) for c in ("id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto")]
                cnt = [cols.index(c) for c in COUNTS]
            elif not line.startswith("#") and idx:
                f = line.rstrip("\n").split("\t")
                a, b = (f[idx[0]], f[idx[1]]), (f[idx[2]], f[idx[3]])
                key = (min(a, b), max(a, b), f[idx[4]])
                seen.setdefault(key, set()).add(i)
                v = [int(f[c]) if f[c].isdigit() else 0 for c in cnt]
                t = totals.setdefault(key, [0, 0, 0])
                t[0] += v[0] + v[1]; t[1] += v[2] + v[3]; t[2] += v[4]
    return seen, totals


def parse_stats_log(path, since=0.0):
    """Sum pkts_proc and pkts_dropped (capture drops) over a worker's stats.log rows from `since` on
    (trial.py's parse_stats_log)."""
    if not os.path.exists(path):
        return {"pkts_proc": 0, "pkts_dropped": 0}
    fields, proc, dropped = [], 0, 0
    for line in open(path):
        if line.startswith("#fields"):
            fields = line.rstrip("\n").split("\t")[1:]
        elif not line.startswith("#") and fields:
            row = dict(zip(fields, line.rstrip("\n").split("\t")))
            if float(row["ts"]) < since:
                continue
            proc += int(row.get("pkts_proc", 0) or 0)
            d = row.get("pkts_dropped", "-")
            dropped += int(d) if d.isdigit() else 0
    return {"pkts_proc": proc, "pkts_dropped": dropped}


def workers_in(out):
    return len(glob.glob(os.path.join(out, "w[0-9]*")))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("run")
    ap.add_argument("--sent", type=int)
    ap.add_argument("--compare")
    ap.add_argument("--tolerance", type=float, default=0.0)
    ap.add_argument("--ebpf", action="store_true", help="the run used steer.py: require steer.log")
    a = ap.parse_args()
    n = workers_in(a.run)
    if not n:
        sys.exit(f"no w<i>/ directories in {a.run}")
    results = []

    def check(name, ok, detail):
        results.append(ok)
        print(f"{'PASS' if ok else 'FAIL'}  {name:<9} {detail}")

    seen, totals = conn_keys(a.run, n)
    split = sorted(k for k, v in seen.items() if len(v) > 1)
    check("split", bool(seen) and not split,
          f"{len(seen):,} connections, {len(split)} in more than one worker's conn.log"
          + (f", e.g. {split[0]} on workers {sorted(seen[split[0]])}" if split else "")
          + ("" if seen else " (no conn.log entries: did the workers see traffic and stop cleanly?)"))

    start_file = os.path.join(a.run, "replay.start")
    since = float(open(start_file).read()) if os.path.exists(start_file) else 0.0
    zeek = [parse_stats_log(os.path.join(a.run, f"w{i}", "stats.log"), since) for i in range(n)]
    got = [w["pkts_proc"] + w["pkts_dropped"] for w in zeek]
    total, dropped = sum(got), sum(w["pkts_dropped"] for w in zeek)
    print(f"      per worker (Zeek): {got}  dropped: {[w['pkts_dropped'] for w in zeek]}")
    slack = a.tolerance * total

    steer_log = os.path.join(a.run, "steer.log")
    steered = None
    if os.path.exists(steer_log) and os.path.getsize(steer_log):
        last = json.loads(open(steer_log).read().strip().splitlines()[-1])
        steered = last["pkts"]
        print(f"      per worker (eBPF): {steered}")
        diff = [g - s for g, s in zip(got, steered)]
        check("steering", len(steered) == n and all(abs(d) <= slack for d in diff),
              f"Zeek minus eBPF count per worker: {diff}")
    elif a.ebpf:
        check("steering", False, f"no steer.log (or it is empty) in {a.run}: did steer.py run and log?")
    else:
        print("      (no steer.log: stock run, steering check skipped)")

    if a.sent is not None:
        ok = abs(total - a.sent) <= slack and dropped == 0
        if steered is not None:
            ok = ok and abs(sum(steered) - a.sent) <= slack
        elif a.ebpf:
            ok = False
        check("sent", ok, f"replayed {a.sent:,}; eBPF saw {sum(steered) if steered else '-'}; "
                           f"Zeek captured {total:,}, dropped {dropped:,}")

    if a.compare:
        other, other_totals = conn_keys(a.compare, workers_in(a.compare))
        only_here, only_there = set(seen) - set(other), set(other) - set(seen)
        differ = sorted(k for k in set(seen) & set(other) if totals[k] != other_totals[k])
        check("compare", not only_here and not only_there and not differ,
              f"{len(seen):,} vs {len(other):,} connections in {a.compare}; {len(only_here)} only here, "
              f"{len(only_there)} only there, {len(differ)} with different packet/byte counts"
              + (f", e.g. {differ[0]}: [packets, IP bytes, missed bytes] {totals[differ[0]]} here vs "
                 f"{other_totals[differ[0]]}" if differ else ""))

    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
