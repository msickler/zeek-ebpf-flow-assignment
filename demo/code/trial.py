#!/usr/bin/env python3
# Author: Jyotsna Arunkumar, written with Claude Code (Anthropic).
"""One multi-worker Zeek trial: N standalone Zeek workers in one AF_PACKET fanout group (stock FANOUT_HASH).

Run on the analyzer (RX) as root:
  sudo python3 trial.py --cfg ~/zeek-performance/cfg.json --pcap mix_web --pps 40000 --workers 4 \
      --duration 30 --out ~/results/test1

Each worker is its own container, pinned to its own physical core on the NIC's NUMA node, capturing with
`-i af_packet::<iface>` and joining fanout group --fanout-id, so the kernel splits flows across workers by a
symmetric flow hash (what a Zeek cluster with lb_method=af_packet does). The generator (TX) replays the pcap
with tcpreplay.

Writes to --out: w<i>/ (each worker's logs), cpu.csv (per-second main-thread CPU % per worker),
tcpreplay.txt, nic.json and summary.json. Prints a one-line summary.
"""
import argparse
import json
import os
import re
import shlex
import statistics
import subprocess
import sys
import threading
import time

CLK = os.sysconf("SC_CLK_TCK")
FANOUT_SCRIPT = """@load policy/misc/stats
redef Stats::report_interval = 1sec;
redef AF_Packet::buffer_size = {buf} * 1024 * 1024;
redef AF_Packet::enable_fanout = T;
redef AF_Packet::fanout_id = {fid};
# fanout_mode is left at its default, FANOUT_HASH (stock symmetric flow hashing)
# demo: write stats.log rows immediately (one row per second) so the live view sees them as they happen
event zeek_init() &priority=-10 {{ Log::set_buf(Stats::LOG, F); }}
"""
MODES = {"full": ["local"], "base": [], "core": ["-b", "base/protocols/conn"]}


def sh(cmd, check=True, timeout=None):
    r = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(f"command failed ({r.returncode}): {cmd}\n{r.stdout}\n{r.stderr}")
    return r


def setup_nic(iface, irq_cpu, ring):
    """RX setup: one queue, IRQ pinned, flow control/GRO/LRO off, performance governor."""
    sh("systemctl stop irqbalance", check=False)
    sh(["ethtool", "-A", iface, "autoneg", "off", "rx", "off", "tx", "off"], check=False)
    sh(["ethtool", "-K", iface, "gro", "off", "lro", "off"], check=False)
    sh(["ethtool", "-G", iface, "rx", str(ring), "tx", str(ring)], check=False)
    if "Combined:\t1" not in sh(["ethtool", "-l", iface], check=False).stdout.split("Current")[-1]:
        sh(["ethtool", "-L", iface, "combined", "1"], check=False)
        time.sleep(3)
    for line in open("/proc/interrupts"):
        if re.search(rf"\b{re.escape(iface)}\b", line):
            irq = line.split(":")[0].strip()
            if irq.isdigit():
                try:
                    open(f"/proc/irq/{irq}/smp_affinity_list", "w").write(str(irq_cpu))
                except OSError:
                    pass
    for g in sh("ls /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor", check=False).stdout.split():
        try:
            open(g, "w").write("performance")
        except OSError:
            pass
    sh(["ip", "link", "set", iface, "up"], check=False)
    # Docker loads conntrack; millions of replayed flows fill its table, after which the kernel drops every new
    # connection (ssh, DNS) and the node looks dead. Zeek captures before netfilter, so untracking costs nothing.
    for chain, flag in (("PREROUTING", "-i"), ("OUTPUT", "-o")):
        rule = [chain, flag, iface, "-j", "CT", "--notrack"]
        if sh(["iptables", "-t", "raw", "-C", *rule], check=False).returncode:
            sh(["iptables", "-t", "raw", "-I", *rule], check=False)


def nic_counters(iface):
    out = {}
    for line in sh(["ethtool", "-S", iface], check=False).stdout.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            if v.strip().isdigit():
                out[k.strip()] = int(v)
    drops = 0
    for line in open("/proc/net/softnet_stat"):
        drops += int(line.split()[1], 16)
    out["softnet_dropped"] = drops
    return out


def main_thread_ticks(pid):
    try:
        f = open(f"/proc/{pid}/task/{pid}/stat").read().rsplit(")", 1)[1].split()
        return int(f[11]) + int(f[12])
    except (OSError, IndexError):
        return None


def container_pid(name):
    return int(sh(["docker", "inspect", "-f", "{{.State.Pid}}", name]).stdout.strip())


def wait_listening(names, timeout=120):
    t0, pending = time.time(), set(names)
    while pending and time.time() - t0 < timeout:
        for n in list(pending):
            st = sh(["docker", "inspect", "-f", "{{.State.Running}}", n], check=False).stdout.strip()
            logs = sh(["docker", "logs", n], check=False)
            text = logs.stdout + logs.stderr
            if st != "true":
                raise RuntimeError(f"worker {n} exited early:\n{text[-1500:]}")
            if "listening on" in text:
                pending.discard(n)
        time.sleep(1)
    if pending:
        raise RuntimeError(f"workers never reported 'listening on': {sorted(pending)}")


def affinity_check(out, workers):
    """Count connections that show up in more than one worker's conn.log (a flow split across workers).
    The key is direction-independent: both endpoints, sorted, plus the protocol."""
    seen = {}
    for i in range(workers):
        path = os.path.join(out, f"w{i}", "conn.log")
        if not os.path.exists(path):
            continue
        idx = None
        for line in open(path):
            if line.startswith("#fields"):
                cols = line.rstrip("\n").split("\t")[1:]
                idx = [cols.index(c) for c in ("id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto")]
            elif not line.startswith("#") and idx:
                f = line.rstrip("\n").split("\t")
                a, b = (f[idx[0]], f[idx[1]]), (f[idx[2]], f[idx[3]])
                seen.setdefault((min(a, b), max(a, b), f[idx[4]]), set()).add(i)
    return {"connections": len(seen), "split_across_workers": sum(len(v) > 1 for v in seen.values())}


def parse_stats_log(path):
    """Sum pkts_proc and pkts_dropped (capture drops) over a worker's stats.log; peak mem."""
    if not os.path.exists(path):
        return {"pkts_proc": 0, "pkts_dropped": 0, "mem_mb_max": 0}
    fields, proc, dropped, mem = [], 0, 0, 0
    for line in open(path):
        if line.startswith("#fields"):
            fields = line.rstrip("\n").split("\t")[1:]
        elif not line.startswith("#") and fields:
            row = dict(zip(fields, line.rstrip("\n").split("\t")))
            proc += int(row.get("pkts_proc", 0) or 0)
            d = row.get("pkts_dropped", "-")
            dropped += int(d) if d.isdigit() else 0
            mem = max(mem, int(row.get("mem", 0) or 0))
    return {"pkts_proc": proc, "pkts_dropped": dropped, "mem_mb_max": mem}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cfg", required=True)
    ap.add_argument("--pcap", required=True)
    ap.add_argument("--pps", type=int, required=True)
    ap.add_argument("--workers", type=int, required=True)
    ap.add_argument("--duration", type=int, default=30)
    ap.add_argument("--out", required=True)
    ap.add_argument("--mode", default="full", choices=MODES)
    # cpu/numa defaults come from cfg.json ("worker_cpus", "irq_cpu", "numa") when set there,
    # else a layout with the NIC on NUMA node 1 (odd cpus).
    ap.add_argument("--worker-cpus", default=None)
    ap.add_argument("--irq-cpu", default=None)
    ap.add_argument("--numa", default=None)
    ap.add_argument("--buf-mb", type=int, default=128)
    ap.add_argument("--fanout-id", type=int, default=23)
    ap.add_argument("--capture", choices=["afpacket", "pcap"], default="afpacket",
                    help="pcap = Zeek's libpcap source (-i IFACE, Pcap::bufsize 128 MB), one worker only")
    ap.add_argument("--steer", choices=["none", "hash", "cost", "p2c"], default="none",
                    help="none = stock FANOUT_HASH; hash/cost/p2c = eBPF fanout program from steer.py")
    ap.add_argument("--steer-args", default="", help="extra arguments for steer.py")
    ap.add_argument("--live", default=None, metavar="TITLE",
                    help="demo: redraw a per-worker view (packet share, drops, CPU) every second under TITLE")
    ap.add_argument("--live-sub", default="", help="demo: second line under the --live title")
    ap.add_argument("--keep-logs", action="store_true",
                    help="keep every worker's Zeek logs (default: keep only stats.log; a trial's logs can be 100s of MB)")
    a = ap.parse_args()
    cfg = json.load(open(os.path.expanduser(a.cfg)))
    a.worker_cpus = a.worker_cpus or cfg.get("worker_cpus", "5,7,9,11,13,15,17,19")
    a.irq_cpu = a.irq_cpu or str(cfg.get("irq_cpu", "1"))
    a.numa = a.numa or str(cfg.get("numa", "1"))
    iface, image = cfg["rx_iface"], cfg["zeek_image"]
    cpus = a.worker_cpus.split(",")[:a.workers]
    if len(cpus) < a.workers:
        sys.exit(f"only {len(cpus)} worker cpus given for {a.workers} workers")
    out = os.path.abspath(os.path.expanduser(a.out))
    # Refuse an --out that already holds a run: steer.py appends to steer.log, and stale w<i>/ logs would mix in.
    if os.path.isdir(out) and any(re.fullmatch(r"w\d+", f) or f in ("steer.log", "summary.json") for f in os.listdir(out)):
        sys.exit(f"{out} already holds a run; use a new --out or remove it first")
    # Refuse while a steer.py still holds this fanout group (e.g. left over from a failed run). Fanout IDs are shared
    # by every interface on the host: this run's slots would be shifted (eBPF) or its workers could not join (stock).
    old = sh(["pgrep", "-f", "--", rf"steer\.py --iface [^ ]+ --fanout-id {a.fanout_id}( |$)"], check=False).stdout.split()
    if old:
        sys.exit(f"steer.py is already running with fanout group {a.fanout_id} (pid {', '.join(old)}); kill it first")
    os.makedirs(out, exist_ok=True)
    names = [f"zw{i}" for i in range(a.workers)]
    sh(["docker", "rm", "-f", *[f"zw{i}" for i in range(16)]], check=False)
    setup_nic(iface, a.irq_cpu, cfg.get("ring", 4096))

    samples = []
    view = None
    if a.live:
        from live import LiveView
        view = LiveView(out, a.workers, a.live, a.live_sub, a.pps, a.duration, samples)
        view.start()
    script = FANOUT_SCRIPT.format(buf=a.buf_mb, fid=a.fanout_id)
    if a.capture == "pcap":
        if a.workers != 1 or a.steer != "none":
            sys.exit("--capture pcap needs --workers 1 and no --steer")
        script += "redef Pcap::bufsize = 128;\n"
    steer = None
    if a.steer != "none":
        script += "redef AF_Packet::fanout_mode = AF_Packet::FANOUT_EBPF;\n"
        ready = os.path.join(out, "steer.ready")
        if os.path.exists(ready):
            os.remove(ready)
        steer = subprocess.Popen(
            ["taskset", "-c", str(cfg.get("steer_cpu", 3)), sys.executable, os.path.join(os.path.dirname(
                os.path.abspath(__file__)), "steer.py"), "--iface", iface, "--fanout-id", str(a.fanout_id),
             "--workers", str(a.workers), "--policy", a.steer, "--ready", ready,
             "--log", os.path.join(out, "steer.log"), *shlex.split(a.steer_args)],
            stdout=open(os.path.join(out, "steer.out"), "w"), stderr=subprocess.STDOUT)
        t0 = time.time()
        while not os.path.exists(ready):
            if steer.poll() is not None or time.time() - t0 > 90:
                steer.kill()
                sys.exit(f"steer.py failed to start; see {out}/steer.out")
            time.sleep(0.5)
    # Everything from the first worker on is inside try/finally, so any failure (a docker run, a worker that never
    # starts) still removes the workers and stops steer.py.
    try:
        for i, (name, cpu) in enumerate(zip(names, cpus)):
            wdir = os.path.join(out, f"w{i}")
            os.makedirs(wdir, exist_ok=True)
            open(os.path.join(wdir, "trial.zeek"), "w").write(script)
            sh(["docker", "run", "-d", "--name", name, "--network", "host", "--cpuset-cpus", cpu,
                "--cpuset-mems", a.numa, "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
                "-v", f"{wdir}:/logs", "-w", "/logs", "--entrypoint", "zeek", image,
                "-i", f"af_packet::{iface}" if a.capture == "afpacket" else iface, *MODES[a.mode], "/logs/trial.zeek"])
            if steer:
                # With steer.py, the fanout slot a worker gets is the order it joins the group (slot 0 is steer.py).
                # Start workers one at a time so slot i+1 is worker w<i>, and steer.log lines up with cpu.csv.
                wait_listening([name])
        wait_listening(names)
        time.sleep(3)
        pids = [container_pid(n) for n in names]
        nic0 = nic_counters(iface)

        stop = threading.Event()

        def sampler():
            prev, t_prev = [main_thread_ticks(p) for p in pids], time.time()
            while not stop.is_set():
                time.sleep(1)
                cur, now = [main_thread_ticks(p) for p in pids], time.time()
                pct = [round(100.0 * (c - p) / (CLK * (now - t_prev)), 1) if c is not None and p is not None else None
                       for c, p in zip(cur, prev)]
                samples.append((round(now, 2), pct))
                prev, t_prev = cur, now

        th = threading.Thread(target=sampler, daemon=True)
        th.start()
        sudo = "sudo " if cfg.get("tx_sudo", True) else ""
        pin = f"taskset -c {cfg['tx_cpus']} " if cfg.get("tx_cpus") else ""
        limit = int(a.pps * a.duration)
        replay = (f"{sudo}{pin}tcpreplay -i {cfg['tx_iface']} -K --loop=0 --limit={limit} --unique-ip "
                  f"--pps={a.pps} {shlex.quote(cfg['tx_pcap_dir'] + '/' + a.pcap + '.pcap')}")
        t_start = time.time()
        if view:
            view.set_phase(f"replaying {a.pcap}", replay_start=True)
        tx = sh(["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", cfg["tx_host"], replay],
                check=False, timeout=a.duration * 4 + 120)
        t_end = time.time()
        if view:
            view.set_phase("replay done, workers draining their queues")
        open(os.path.join(out, "tcpreplay.txt"), "w").write(f"$ {replay}\n{tx.stdout}\n{tx.stderr}")
        # let workers drain: wait until every worker's CPU stays under 3% for 3 seconds (max 120 s)
        quiet, t0 = 0, time.time()
        while time.time() - t0 < 120:
            time.sleep(1)
            if samples and all(x is not None and x < 3 for x in samples[-1][1]):
                quiet += 1
                if quiet >= 3:
                    break
            else:
                quiet = 0
        stop.set()
        th.join()
        nic1 = nic_counters(iface)
    finally:
        if view:
            view.set_phase("stopping workers")
        sh(["docker", "stop", "-t", "30", *names], check=False, timeout=120)
        sh(["docker", "rm", "-f", *names], check=False)
        if steer:
            steer.terminate()
            try:
                steer.wait(20)
            except subprocess.TimeoutExpired:
                steer.kill()

    if view:
        view.finish()
    m = re.search(r"Successful packets:\s+(\d+)", tx.stdout)
    sent = int(m.group(1)) if m else None
    actual = re.search(r"Rated:.*?([\d.]+) pps", tx.stdout)
    workers = [parse_stats_log(os.path.join(out, f"w{i}", "stats.log")) for i in range(a.workers)]
    proc = sum(w["pkts_proc"] for w in workers)
    nic = {k: nic1.get(k, 0) - nic0.get(k, 0) for k in ("rx_packets", "rx_missed_errors", "rx_no_dma_resources",
                                                         "rx_dropped", "softnet_dropped")}
    json.dump(nic, open(os.path.join(out, "nic.json"), "w"), indent=1)
    with open(os.path.join(out, "cpu.csv"), "w") as fh:
        fh.write("t," + ",".join(f"w{i}" for i in range(a.workers)) + "\n")
        for t, pct in samples:
            fh.write(f"{t}," + ",".join("" if x is None else str(x) for x in pct) + "\n")
    # per-second imbalance over the replay window, skipping 5 s warm-up and seconds where workers are idle
    active = [pct for t, pct in samples if t_start + 5 <= t <= t_end and None not in pct and statistics.mean(pct) > 5]
    imb = [max(p) / statistics.mean(p) for p in active]
    mean_cpu = [round(statistics.mean(p[i] for p in active), 1) if active else None for i in range(a.workers)]
    max_cpu = [max((p[i] for p in active), default=None) for i in range(a.workers)]
    loss = None if not sent else round(1 - proc / sent, 6)
    summary = {
        "pcap": a.pcap, "pps_target": a.pps, "pps_actual": float(actual.group(1)) if actual else None,
        "workers": a.workers, "worker_cpus": cpus, "mode": a.mode, "duration": a.duration,
        "sent": sent, "processed": proc, "loss_total": loss,
        "capture_dropped": sum(w["pkts_dropped"] for w in workers), "nic": nic,
        "per_worker": [{"cpu": c, **w, "cpu_mean": mc, "cpu_max": xc} for c, w, mc, xc in
                       zip(cpus, workers, mean_cpu, max_cpu)],
        "imbalance_cpu_per_sec": {"median": round(statistics.median(imb), 3) if imb else None,
                                  "p95": round(sorted(imb)[int(0.95 * (len(imb) - 1))], 3) if imb else None,
                                  "max": round(max(imb), 3) if imb else None, "seconds": len(imb)},
        "pkt_share": [round(w["pkts_proc"] / proc, 4) if proc else None for w in workers],
        "tx_rc": tx.returncode, "capture": a.capture, "steer": a.steer, "steer_args": a.steer_args,
        "affinity": affinity_check(out, a.workers),
    }
    json.dump(summary, open(os.path.join(out, "summary.json"), "w"), indent=1)
    if not a.keep_logs:
        for i in range(a.workers):
            wdir = os.path.join(out, f"w{i}")
            for f in os.listdir(wdir) if os.path.isdir(wdir) else []:
                if f.endswith(".log") and f != "stats.log":
                    os.remove(os.path.join(wdir, f))
    print(("\033[2m" if a.live else "") + f"{a.pcap} N={a.workers} pps={a.pps} sent={sent} proc={proc} loss={loss} "
          f"capdrop={summary['capture_dropped']} nicmiss={nic['rx_missed_errors']} "
          f"cpu_mean={mean_cpu} cpu_max={max_cpu} imb(med/p95/max)={summary['imbalance_cpu_per_sec']['median']}/"
          f"{summary['imbalance_cpu_per_sec']['p95']}/{summary['imbalance_cpu_per_sec']['max']} "
          f"share={summary['pkt_share']}" + ("\033[0m" if a.live else ""))  # dim in the demo: detail, not the story


if __name__ == "__main__":
    main()
