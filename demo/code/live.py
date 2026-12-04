"""Live per-worker terminal view for trial.py --live (demo only).

Redraws once a second. For each worker it shows, from that worker's stats.log (1 s rows, unbuffered):
  - packets/s and its share of all packets, as a bar against the fair share (1/N) and as "x fair"
  - capture drops in the last second, in total, and a timeline with one column per second of the replay
  - main-thread CPU % from trial.py's sampler (secondary: idle Zeek workers poll, so CPU % stays high
    even when a worker has spare capacity; packet share and drops are the real signal)
"""
import os
import sys
import threading
import time

RST, BOLD, DIM = "\033[0m", "\033[1m", "\033[2m"
RED, GRN, YEL, CYN = "\033[31m", "\033[32m", "\033[33m", "\033[36m"
BAR_W = 24


class Tail:
    """Incrementally reads new rows of one Zeek stats.log."""

    def __init__(self, path):
        self.path, self.pos, self.fields, self.buf = path, 0, [], ""

    def rows(self):
        if not os.path.exists(self.path):
            return []
        with open(self.path) as f:
            f.seek(self.pos)
            data = f.read()
            self.pos = f.tell()
        self.buf += data
        lines = self.buf.split("\n")
        self.buf = lines.pop()  # keep a partial last line for next time
        out = []
        for line in lines:
            if line.startswith("#fields"):
                self.fields = line.split("\t")[1:]
            elif line and not line.startswith("#") and self.fields:
                r = dict(zip(self.fields, line.split("\t")))
                d = r.get("pkts_dropped", "-")
                try:
                    ts = float(r.get("ts", 0))
                except ValueError:
                    ts = 0.0
                out.append((ts, int(r.get("pkts_proc", 0) or 0), int(d) if d.isdigit() else 0))
        return out


class LiveView(threading.Thread):
    def __init__(self, out, workers, title, subtitle, pps, duration, samples):
        super().__init__(daemon=True)
        self.n, self.title, self.subtitle, self.pps, self.duration = workers, title, subtitle, pps, duration
        self.samples = samples  # trial.py's list of (t, [cpu% per worker])
        self.tails = [Tail(os.path.join(out, f"w{i}", "stats.log")) for i in range(workers)]
        self.tot_p, self.tot_d = [0] * workers, [0] * workers
        self.tl_w = duration + 5                  # timeline: one column per second of replay, plus drain
        self.hist = [[0] * self.tl_w for _ in range(workers)]  # drops per worker per replay second
        self.pk = [[0] * self.tl_w for _ in range(workers)]    # packets per worker per replay second
        self.by_sec = {}  # replay second -> packets per worker, unclamped (for the final per-second summary)
        self.seen = [-1] * workers                             # latest replay second each worker reported
        self.phase, self.t_replay, self.stop = "starting Zeek workers", None, threading.Event()
        self.ever_dropped = set()
        self.final = False  # last frame: whole-run totals instead of the last second

    def set_phase(self, phase, replay_start=False):
        self.phase = phase
        if replay_start:
            self.t_replay = time.time()

    def poll(self):
        for i, t in enumerate(self.tails):
            for ts, p, d in t.rows():
                # Only count rows from the replay on: before it, workers are still starting up.
                if self.t_replay is None or ts < self.t_replay:
                    continue
                self.tot_p[i] += p
                self.tot_d[i] += d
                # Whole clock seconds (as compare.py groups them), numbered from the one the replay started in.
                raw = int(ts) - int(self.t_replay)
                self.by_sec.setdefault(raw, [0] * self.n)[i] += p
                sec = min(self.tl_w - 1, max(0, raw))
                self.hist[i][sec] += d
                self.pk[i][sec] += p
                self.seen[i] = max(self.seen[i], sec)
                if d:
                    self.ever_dropped.add(i)

    def render(self):
        n, L = self.n, []
        el = int(time.time() - self.t_replay) if self.t_replay else 0
        clock = f"t = {min(el, self.duration):2d} / {self.duration} s" if self.t_replay else ""
        L.append(f"{BOLD}{self.title}{RST}")
        L.append(f"{DIM}{self.subtitle}{RST}")
        L.append(f"offered load {BOLD}{self.pps:,} pps{RST} to {n} workers  "
                 f"(fair share = {100 / n:.1f}% each)   {CYN}{self.phase}{RST}  {clock}")
        L.append("")
        if not self.t_replay:  # no table until traffic starts
            L.append(f"{DIM}waiting for the replay to start...{RST}")
            return L
        L.append(f"{'worker':<7}{'packets' if self.final else 'packets/s':>10}  {'share of packets  (│ = fair share)':<{BAR_W + 9}}"
                 f"{'x fair':>7}{'drops/s':>9}{'drops total':>13}  {f'drops, by second of replay (0-{self.duration} s)':<{self.tl_w}}  cpu")
        # Per-second view: the latest second every worker has reported, so a frame never mixes workers that
        # have written this second's row with workers that haven't yet.
        # After the replay ends, hold the last full replay second: while draining, only the workers that still
        # have queued packets report any, which would make them look overloaded.
        # Also skip ramp-up seconds (under half the offered rate): with only a few flows started, one worker can
        # hold nearly every packet.
        sec = min(min(self.seen), self.duration - 1)
        while sec >= 0 and sum(self.pk[i][sec] for i in range(n)) < 0.5 * self.pps:
            sec -= 1
        if not self.final and sec < 0:
            L.append(f"{DIM}waiting for the first second of stats from all {n} workers...{RST}")
            return L
        rows = [(p, 0) for p in self.tot_p] if self.final else [(self.pk[i][sec], self.hist[i][sec]) for i in range(n)]
        cur = [p for p, _ in rows]
        tot = sum(cur)
        cpu = self.samples[-1][1] if self.samples else [None] * n
        if self.final:  # mean over the busy seconds, not the idle last sample
            busy = [c for _, c in self.samples if None not in c and sum(c) / n > 5]
            cpu = [sum(c[i] for c in busy) / len(busy) for i in range(n)] if busy else cpu
        fair_col = BAR_W // 2  # the bar spans 0 .. 2x fair share, so fair share is its midpoint
        now_col = min(self.tl_w, el + 1)
        for i in range(n):
            p, d = rows[i]
            share = p / tot if tot else 0.0
            xf = share * n
            fill = min(BAR_W, int(round(share / (2 / n) * BAR_W)))
            col = RED if d else (YEL if xf > 1.25 else GRN)
            bar = "".join(f"{RST}{BOLD}│{RST}{col}" if k == fair_col else ("█" if k < fill else "·")
                          for k in range(BAR_W))
            sp = "".join(f"{DIM}·{RST}" if x == 0 and k < now_col else " " if x == 0 else
                         f"{RED}{'▂' if x < 1000 else '▅' if x < 5000 else '█'}{RST}"
                         for k, x in enumerate(self.hist[i]))
            c = cpu[i] if i < len(cpu) else None
            flag = f" {RED}{BOLD}<< DROPPING{RST}" if d or (self.final and self.tot_d[i]) else ""
            L.append(f"w{i:<6}{p:>10,}  {col}{bar}{RST} {100 * share:5.1f}%  {col}{xf:5.2f}x{RST}"
                     f"{(RED if d else DIM)}{d:>9,}{RST}{(RED if self.tot_d[i] else DIM)}{self.tot_d[i]:>13,}{RST}  "
                     f"{sp}  {'' if c is None else f'{c:3.0f}%'}{flag}")
        td, tp = sum(self.tot_d), sum(self.tot_p)
        cur_d = sum(d for _, d in rows)
        L.append("")
        busiest = max(range(n), key=lambda i: cur[i]) if tot else None
        L.append(f"{'total':<7}{tot:>10,}  {'':<{BAR_W + 9}}{'':>7}{cur_d:>9,}{td:>13,}")
        if busiest is not None:
            line = (f"busiest worker: {BOLD}w{busiest}{RST} at {BOLD}{cur[busiest] * n / tot:.2f}x{RST} "
                    f"its fair share" + (" over the whole run" if self.final else " this second"))
            if self.final:  # the per-second view above showed a different busiest worker from second to second
                xs = sorted(max(c) * n / sum(c) for c in self.by_sec.values() if sum(c) >= 0.5 * self.pps)
                if xs:
                    line += (f";  busiest worker in each second (it changes): median {BOLD}{xs[len(xs) // 2]:.2f}x"
                             f"{RST}, max {BOLD}{xs[-1]:.2f}x{RST}")
            L.append(line)
        lossc = RED if td else GRN
        L.append(f"packets dropped so far: {lossc}{BOLD}{td:,}{RST} "
                 f"({lossc}{100 * td / (tp + td) if tp + td else 0:.2f}%{RST})   "
                 f"workers that dropped: {lossc}{BOLD}{len(self.ever_dropped)} of {n}{RST}"
                 + (f"  ({', '.join(f'w{i}' for i in sorted(self.ever_dropped))})" if self.ever_dropped else ""))
        return L

    def draw(self):
        sys.stdout.write("\033[H" + "\n".join(line + "\033[K" for line in self.render()) + "\033[J")
        sys.stdout.flush()

    def run(self):
        sys.stdout.write("\033[2J")
        while not self.stop.is_set():
            self.poll()
            self.draw()
            self.stop.wait(1)

    def finish(self):
        self.stop.set()
        self.join()
        self.poll()
        self.final, self.phase = True, "done: whole-run totals"
        self.draw()
        sys.stdout.write("\n")
