# Demo: stock Zeek vs. load-aware flow placement, live

A terminal demo that lasts around 3 minutes. The same traffic is replayed at the same rate twice to 8 Zeek workers, and a
live view shows each worker's share of the packets and its drops:

1. **Stock Zeek** (kernel `FANOUT_HASH`). The hash puts each long HTTP download on a worker that also gets its
   share of the web mix. A worker carrying a download runs at about 1.9× its fair share in a typical second, and
   one of them drops packets while the others have spare capacity.
2. **Our fix** (`steer.py`, policy `p2c`, every packet costing the same). Each new flow goes to the less loaded of
   two hash-chosen workers. Flows never move, so each download still lands on one worker, but new web flows avoid
   the workers carrying them. Nothing is dropped.

It needs two CloudLab nodes connected by one experiment link: a generator (TX) that replays the pcap with
`tcpreplay`, and an analyzer (RX) that runs the Zeek workers. We used c8220 nodes with Ubuntu 22.04 and a 10 GbE link.

## Files

| file | what it does | runs on |
|---|---|---|
| `setup.sh` | Sets up both nodes: packages, the Zeek Docker image (`zeek/zeek:9.0.1`), the code, `cfg.json` and the pcaps | your laptop |
| `demo.sh` | The demo itself: stock, then the fix, each with the live view, then a side-by-side table | RX |
| `compare.py` | The side-by-side table, from each run's `summary.json` | RX |
| `code/trial.py` | Runs one trial: starts the workers (and `steer.py` for the fix), replays the pcap from TX, writes `summary.json`. Refuses an `--out` that already holds a run, or to start while a `steer.py` still holds its fanout group; if it fails partway, it stops the workers and `steer.py` | RX |
| `code/live.py` | The live view `trial.py --live` shows | RX |
| `code/generator/` | Builds the pcaps: the web mix, and the web mix plus 2 HTTP downloads (`mix_h2_p2`) | TX |
| `../ebpf_zeek/steer.py` | The eBPF flow-placement program; `setup.sh` copies it to RX | RX |

## Run it

1. **Set up** from your laptop, about 20 minutes, safe to re-run. It needs passwordless SSH and sudo on both nodes.
   ```
   demo/setup.sh USER@<generator> USER@<analyzer>
   ```
2. **Run** in a terminal at least 150 columns wide and 24 rows tall:
   ```
   ssh USER@<analyzer>
   cd ~/demo && ./demo.sh          # 6 s pause between the two runs
   
   PAUSE=enter ./demo.sh           # wait for Enter between the runs
   ```
   Results go to `~/demo/results/demo/<timestamp>/`. 
   
   You can only run one demo (or `trial.py`, or `ebpf_zeek/start.sh`) at a time on RX. Each one starts by removing
   any other run's Zeek workers.
   
   If a run stops with "steer.py is already running", a `steer.py` from an earlier run was left behind. You can stop it with `sudo pkill -f 'python3 .*steer\.py --iface'` and start again.

## A note on the rate

For our presentation, we calibrated the rate (165,000 pps, the `demo.sh` default) to sit right around the no-drop rate (NDR) of our fix on our nodes, a rate at which stock Zeek already drops packets on one worker. On other nodes, or after a reboot, the numbers will differ: the zero-loss rate varies between node pairs, and the kernel's hash is reseeded at every boot, which changes which workers the downloads land on. Stock might lose
more or less than we saw, and the fix might lose a little too. The difference in performance should still be visible: under stock, the workers carrying the downloads run far above their fair share while the others sit below it; with the fix, every worker should stay closer to its fair share. To try another rate, run `RATE=150000 ./demo.sh`.

## Reading the live view

- **share of packets**: each worker's share of the packets in one second of the replay, as a bar from 0 to 2×
  fair share. `│` marks the fair share (12.5% with 8 workers). Green: normal; yellow: above 1.25× fair; red:
  dropping. The table appears once the replay starts and every worker has reported a full second.
- **x fair**: share ÷ fair share. The last frame and the final table show it over the whole run and per second
  (median / max).
- **total**: packets the workers *processed* that second. It can differ from the replay rate by a few percent,
  because packets wait in each worker's buffer.
- **drops**: AF_PACKET capture drops, per second and in total, plus a timeline with one column per second of the
  replay (`·` none; ▂ < 1,000; ▅ < 5,000; █ more).
- **cpu**: the Zeek main thread's CPU %.

Packet and drop counts come from Zeek's own `stats.log` (written once a second by each worker). `trial.py` samples
CPU from `/proc`. The final table's "split flows" column counts connections that appear in more than one
worker's `conn.log`.
