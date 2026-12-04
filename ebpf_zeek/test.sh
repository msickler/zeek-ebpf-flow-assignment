#!/usr/bin/env bash
# Self-test on one Linux machine, no second node needed: replay an IPv4 pcap through a veth pair, first into a
# single stock Zeek worker (the reference: it sees all the traffic), then into N workers per eBPF policy, and run
# check.py on each run (eBPF runs are compared with the reference).
#   sudo ./test.sh PCAP [WORKERS] [PPS]          defaults: 4 workers, 5000 pps (low, so nothing is dropped)
#   sudo POLICIES="p2c cost hash stock" ./test.sh PCAP   several policies (default: p2c; stock = N workers with FANOUT_HASH)
#   STEER_ARGS=...                               passed through to steer.py (see start.sh)
# Results: ./test-runs/<timestamp>/<policy>/. Exit code 0 if every check passes.
set -uo pipefail
[ $# -ge 1 ] || { sed -n 2,7p "$0"; exit 2; }
PCAP=$(realpath "$1") N=${2:-4} PPS=${3:-5000} POLICIES=${POLICIES:-p2c}
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${OUT:-$HERE/test-runs/$(date +%Y%m%d-%H%M%S)}
A=zt0 B=zt1   # tcpreplay sends on A; the workers capture on B
cur=""
cleanup() { [ -n "$cur" ] && "$HERE/stop.sh" "$cur" >/dev/null 2>&1; ip link del "$A" 2>/dev/null; }
trap cleanup EXIT

ip link del "$A" 2>/dev/null
ip link add "$A" type veth peer name "$B" || exit 1
for i in "$A" "$B"; do
  sysctl -qw "net.ipv6.conf.$i.disable_ipv6=1"          # no IPv6 neighbor discovery: only the pcap's packets
  ethtool -K "$i" gro off gso off tso off >/dev/null 2>&1   # deliver packets exactly as replayed
  ip link set "$i" up
done

run() {   # run NAME POLICY WORKERS: start workers, replay the pcap once, wait, stop
  cur=$OUT/$1
  "$HERE/start.sh" "$B" "$3" "$2" "$cur" || { stop; return 1; }   # start.sh also cleans up after itself
  sleep 2
  date +%s.%N >"$cur/replay.start"   # check.py ignores packets the workers counted before this (startup)
  tcpreplay -i "$A" --pps="$PPS" "$PCAP" >"$cur/tcpreplay.txt" 2>&1 || { cat "$cur/tcpreplay.txt"; stop; return 1; }
  sleep 5   # workers finish their queues; stats.log and steer.log write once a second
  stop
}
stop() { "$HERE/stop.sh" "$cur" >/dev/null 2>&1; cur=""; }   # every path out of run() stops its workers and steer.py
sent() { sed -n 's/.*Successful packets: *\([0-9]*\).*/\1/p' "$OUT/$1/tcpreplay.txt"; }

fail=0
echo "== reference: 1 stock worker, $PPS pps: $PCAP"
if run ref stock 1; then python3 "$HERE/check.py" "$OUT/ref" --sent "$(sent ref)" || fail=1; else fail=1; fi
for p in $POLICIES; do
  echo "== $p, $N workers"
  ebpf=""; [ "$p" = stock ] || ebpf=--ebpf     # eBPF runs must have a steer.log
  if run "$p" "$p" "$N"; then
    python3 "$HERE/check.py" "$OUT/$p" $ebpf --sent "$(sent "$p")" --compare "$OUT/ref" || fail=1
  else fail=1; fi
done
echo; [ $fail = 0 ] && echo "ALL CHECKS PASSED ($OUT)" || echo "SOME CHECKS FAILED ($OUT)"
exit $fail
