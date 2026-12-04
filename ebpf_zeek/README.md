# eBPF flow placement for Zeek workers

`steer.py` loads an eBPF program into an AF_PACKET fanout group, deciding which Zeek worker should get each packet. The worker is chosen on the first packet of each flow. A flow table then stores that decision, using a symmetric 5-tuple key, so all later packets are sent to the same worker.

Stock Zeek's `FANOUT_HASH` places flows by hash alone, ignoring load and cost.

Placement policies (`steer.py --policy`):
- **`p2c`** ("power of two choices", default): two hashes of the flow name two candidate workers; the new flow goes to the less loaded one.
- **`cost`**: the new flow goes to the least loaded of all workers.
- **`hash`**: plain symmetric hash, like stock.

A worker's load is the estimated cost of the packets recently sent to it, decayed by 0.8 every 20 ms (by default). Costs are set
per protocol class (DNS, TLS, HTTP, SSH, other) by port, per packet and per new flow, in ns. With no `--cost` they
are our profiled defaults. The load-aware version we demoed gives every packet the same cost:
`--cost dns=1000:0,tls=1000:0,http=1000:0,ssh=1000:0,raw=1000:0`.

## Files

| file | what it does |
|---|---|
| `steer.py` | The eBPF program and its user-space agent (decays the load; writes per-worker counts to a log every second) |
| `start.sh` | Starts `steer.py`, then N Zeek workers in Docker, one at a time, on one interface |
| `stop.sh` | Stops the workers (Zeek flushes its logs), then `steer.py` |
| `check.py` | Correctness checks on a run directory (`--ebpf` for a run that used `steer.py`, which then fails if `steer.log` is missing) |
| `test.sh` | Self-test on one machine. It first replays a PCAP through a virtual Ethernet pair into one stock worker, as a reference. It then does the same into N workers per the chosen policy, and runs `check.py` |

## Requirements

Linux with root, Docker, bcc and the kernel headers for the running kernel. `test.sh` also needs `tcpreplay`. On
Ubuntu 22.04:
```
sudo apt-get update
sudo apt-get install -y docker.io bpfcc-tools python3-bpfcc "linux-headers-$(uname -r)" tcpreplay ethtool
sudo docker pull zeek/zeek:9.0.1
```

## Start Zeek with the eBPF program

```
sudo ./start.sh IFACE WORKERS [POLICY] [OUT]        # e.g. sudo ./start.sh enp130s0f0 8 p2c run1
sudo ./stop.sh run1
```
- `POLICY` is `p2c` (default), `cost`, `hash`, or `stock` for the kernel's `FANOUT_HASH` without eBPF.
- `OUT/w<i>/` holds worker i's Zeek logs, and `OUT/steer.log` has the program's per-worker packet and flow counts.
  `OUT` must be new (or hold no earlier run), so `check.py` never reads a stale log.
- **One run per host at a time.** `start.sh` removes every container named `zw0`–`zw15` before it starts, so it
  stops any other run's workers, on any interface. Stop a previous run with `stop.sh` before starting the next.
- `start.sh` refuses to start while a `steer.py` still holds the same fanout group (`FANOUT_ID`), for example one
  left over from a run that was killed, and if it fails partway it stops whatever it had started.
- Optional environment variables:
  - `STEER_ARGS`: extra `steer.py` arguments, e.g. `sudo STEER_ARGS="--cost dns=1000:0,tls=1000:0,http=1000:0,ssh=1000:0,raw=1000:0" ./start.sh enp130s0f0 8`.
  - `CPUS=2,3,4,5`: pin one worker per CPU.
  - `IMAGE`: the Zeek image (default `zeek/zeek:9.0.1`).
  - `FANOUT_ID`: the fanout group ID (default 23).

The workers start one at a time. The program returns a fanout *slot*, and slots follow join order:
`steer.py` takes slot 0, then worker i gets slot i+1.

## Test it

1. **Build a small IPv4 test pcap** with the generator from `../demo`: the web mix plus 2 long HTTP downloads,
   about 28k packets.
   ```
   cd ../demo/code/generator
   python3 make_pcaps.py --out-dir /tmp/pcaps --dst-mac 02:00:00:00:00:02 --scale 0.02 --only mix_web
   python3 add_downloads.py /tmp/pcaps/mix_web.pcap /tmp/pcaps/mix_h2.pcap 2 0.20 --kind http --place 2 --seed 2
   cd -
   ```
2. **Run the test** from this folder (`ebpf_zeek/`):
   ```
   sudo ./test.sh /tmp/pcaps/mix_h2.pcap                            # 4 workers, 5000 pps, policy p2c
   
   sudo POLICIES="p2c cost hash stock" ./test.sh /tmp/pcaps/mix_h2.pcap 8
   ```
   It creates a virtual Ethernet pair (`zt0` → `zt1`). It replays the pcap once into a **single stock worker**,
   which sees all the traffic then uses run is the reference. Next, it replays the
   pcap once into N workers per policy (`stock` means N workers with the kernel's `FANOUT_HASH`) and runs these
   checks. The rate is kept low so that nothing is dropped and every check can expect exact counts. It passes
   `--ebpf` to `check.py` for every policy but `stock`. If a run fails (workers don't start, `tcpreplay` fails),
   `test.sh` stops that run's workers and `steer.py` before the next policy, so a failure can't spill into later runs.

| check | passes when | shows that |
|---|---|---|
| `split` | no connection appears in more than one worker's `conn.log` | flow affinity holds |
| `steering` | (eBPF policies only) for every worker, the packets the program sent it (`steer.log`) equal the packets that Zeek worker captured (`stats.log`) | the worker the program picks is the one that receives the packet, and nothing goes elsewhere |
| `sent` | the program saw every replayed packet (eBPF policies only), and Zeek captured them all with no drops | no packet is lost or added |
| `compare` | the run logged the same connections as the reference, each with the same packets, IP bytes and missed bytes | Zeek's analysis is unchanged |

It ends with `ALL CHECKS PASSED` (exit code 0) or `SOME CHECKS FAILED`.

You can also run `python3 check.py OUT [--ebpf] [--sent N] [--compare REF_OUT]` on any run directory from `start.sh`;
pass `--ebpf` for any policy but `stock`.

The test only works with a pcap and rate that one (reference) Zeek worker can keep up with: if it drops packets, its `sent` check fails and `compare` has no complete reference to check against.

## Current Limitations

- **IPv4 only.** Every non-IPv4 packet (IPv6 or ARP, for example) goes to worker 0. This keeps affinity but
  concentrates all of that traffic on one worker. `steer.log` counts these packets as worker 0's (class `raw`), so
  the checks still hold on a pcap that contains some.
- **Tunnels.** Encapsulated traffic is placed by its outer header, so a whole tunnel counts as one flow.
- **IP fragments.** The program reads ports right after the IPv4 header without checking for fragments. Fragments
  after the first carry payload there, not ports, so they land on arbitrary workers, and the data is lost. Connections 
  aren't split, but they fail `compare`. Zeek can have the kernel reassemble fragments before fanout 
  (AF_Packet::enable_defrag), but that is off by default (including with stock alongside FANOUT_HASH), and we leave it off. Turning it 
  on would also require steer.py to set PACKET_FANOUT_FLAG_DEFRAG, because every socket in a fanout group must 
  use the same flags.
    - https://docs.zeek.org/en/current/scripts/base/init-bare.zeek.html#id-AF_Packet::enable_defrag
- **At most 16 workers.**
- **One run per host.** Workers always use the container names `zw0`–`zw15`, and fanout group IDs are shared by every interface on the host, so two runs can't share a machine, even on different interfaces.
- **Restarts.** If a worker or `steer.py` restarts, the slot numbers shift and existing flows go to the wrong
  worker. Restart the whole group with `stop.sh` followed by `start.sh`.
- **Flow table size.** The table holds 4,194,304 flows (LRU). If an idle flow is evicted, its next packet is placed as a new flow and may go to another worker.