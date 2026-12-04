# Load-Aware and Cost-Aware Flow Assignment for Multi-Worker Zeek Clusters

Zeek scales across CPU cores by running several workers, with the kernel splitting traffic between them by flow.
Stock Zeek uses AF_PACKET's `FANOUT_HASH`, which places each flow by a hash of its addresses and ports. That
balances the *number* of flows, not the work, so a worker that draws a large download or several expensive flows
can drop packets while the others sit idle. We replace the hash with an eBPF program that places each new flow on a
less loaded worker, while keeping every packet of a flow on one worker.

| Folder | Purpose |
|---|---|
| [`demo/`](demo/) | A live terminal demo on two CloudLab nodes. The same traffic is replayed at the same rate to 8 workers, first with stock Zeek and then with our program. |
| [`ebpf_zeek/`](ebpf_zeek/) | Contains the eBPF program (`steer.py`), scripts to start Zeek workers with it on Linux, and a self-test that checks for errors. |

The `ebpf_zeek/` self-test verifies:

- No connection is split across workers.
- Every packet is delivered to the worker selected by the program (for the eBPF policies).
- No packets are lost.
- The same connections are logged as with a single stock Zeek worker.

Each folder's README explains how to run it. `demo/` uses `ebpf_zeek/steer.py`, so the two folders should stay horizontal to one another.

Our testing was completed on CloudLab Clemson cluster c8220 nodes, running Ubuntu 22.04 and Linux kernel 5.15.

Attribution: This code and documentation in this bottleneck mitigation was created with the assistance of Claude Code.