#!/usr/bin/env bash
# Start N Zeek workers on IFACE in one AF_PACKET fanout group, with steer.py's eBPF program choosing the worker
# for each new flow. Worker startup follows demo/code/trial.py (same image, script and start order).
#   sudo ./start.sh IFACE WORKERS [POLICY] [OUT]
#     POLICY  p2c (default) | cost | hash   eBPF placement by steer.py
#             stock                         kernel FANOUT_HASH, no eBPF (for comparison)
#     OUT     run directory (default ./run), new or without an earlier run in it: w<i>/ holds worker i's Zeek
#             logs; steer.log, steer.out
#   Optional environment: STEER_ARGS (extra steer.py arguments, e.g. "--cost dns=1000:0,tls=1000:0,http=1000:0,ssh=1000:0,raw=1000:0"),
#   CPUS (comma list, one per worker, e.g. 2,3,4,5), IMAGE (default zeek/zeek:9.0.1), FANOUT_ID (default 23).
# Stop with ./stop.sh OUT. If start.sh fails, it stops whatever it had started.
# One run per host at a time: starting removes every zw0..zw15 container, so it stops any other run's workers.
set -euo pipefail
[ $# -ge 2 ] || { sed -n 2,10p "$0"; exit 2; }
IFACE=$1 N=$2 POLICY=${3:-p2c} OUT=$(realpath -m "${4:-run}")
IMAGE=${IMAGE:-zeek/zeek:9.0.1} FID=${FANOUT_ID:-23} HERE=$(cd "$(dirname "$0")" && pwd)
# Refuse an OUT that already holds a run: a stale steer.log or extra w<i>/ would be read by check.py as this run's.
if ls -d "$OUT"/w[0-9]* >/dev/null 2>&1 || [ -e "$OUT/steer.log" ]; then
  echo "$OUT already holds a run; use a new OUT or remove it first" >&2; exit 1
fi
# Refuse to start while a steer.py still holds this fanout group (e.g. left over from a run that failed). Fanout IDs
# are shared by every interface on the host, so this applies whatever interface it runs on: this run's slots would be
# shifted (eBPF), or its workers could not join the group at all (stock, or another interface).
if old=$(pgrep -f -- "steer\.py --iface [^ ]+ --fanout-id $FID( |\$)"); then
  echo "steer.py is already running with fanout group $FID (pid $(echo $old)); stop it first" \
    "(sudo ./stop.sh OLD_OUT, or kill it). Only one run per host is supported." >&2
  exit 1
fi
mkdir -p "$OUT"
docker rm -f $(seq -f zw%g 0 15) >/dev/null 2>&1 || true
# From here on, a failure stops what this script started (workers and steer.py), so nothing is left holding the group.
trap 'rc=$?; [ $rc -eq 0 ] || { echo "start.sh failed; stopping what it started" >&2; "$HERE/stop.sh" "$OUT" >/dev/null 2>&1; }; exit $rc' EXIT

MODE=""
if [ "$POLICY" != stock ]; then
  MODE="redef AF_Packet::fanout_mode = AF_Packet::FANOUT_EBPF;"
  rm -f "$OUT/steer.ready" "$OUT/steer.log"
  # steer.py joins the fanout group first (slot 0) and attaches the program; it must start before any worker.
  python3 "$HERE/steer.py" --iface "$IFACE" --fanout-id "$FID" --workers "$N" --policy "$POLICY" \
    --ready "$OUT/steer.ready" --log "$OUT/steer.log" ${STEER_ARGS:-} >"$OUT/steer.out" 2>&1 &
  echo $! >"$OUT/steer.pid"
  for _ in $(seq 90); do
    [ -f "$OUT/steer.ready" ] && break
    kill -0 "$(cat "$OUT/steer.pid")" 2>/dev/null || { cat "$OUT/steer.out"; exit 1; }
    sleep 1
  done
  [ -f "$OUT/steer.ready" ] || { echo "steer.py did not start; see $OUT/steer.out" >&2; exit 1; }
fi

IFS=, read -r -a CPU <<<"${CPUS:-}"
for i in $(seq 0 $((N - 1))); do
  mkdir -p "$OUT/w$i"
  cat >"$OUT/w$i/run.zeek" <<EOF
@load policy/misc/stats
redef Stats::report_interval = 1sec;
redef AF_Packet::buffer_size = 128 * 1024 * 1024;
redef AF_Packet::enable_fanout = T;
redef AF_Packet::fanout_id = $FID;
$MODE
EOF
  docker run -d --name "zw$i" --network host --cap-add NET_ADMIN --cap-add NET_RAW \
    ${CPU[$i]:+--cpuset-cpus "${CPU[$i]}"} -v "$OUT/w$i:/logs" -w /logs --entrypoint zeek "$IMAGE" \
    -i "af_packet::$IFACE" local /logs/run.zeek >/dev/null
  # With eBPF, a worker's fanout slot is the order it joins (slot i+1 = worker i, which is what steer.log's
  # per-worker counts assume), so wait for each worker to be capturing before starting the next.
  for _ in $(seq 120); do
    [ "$(docker inspect -f '{{.State.Running}}' "zw$i")" = true ] || { docker logs "zw$i" 2>&1 | tail -20; exit 1; }
    docker logs "zw$i" 2>&1 | grep -q "listening on" && break
    sleep 1
  done
  docker logs "zw$i" 2>&1 | grep -q "listening on" || { echo "worker zw$i never started capturing" >&2; exit 1; }
done
echo "$N workers capturing on $IFACE ($POLICY); logs in $OUT/w*/. Stop with: sudo $HERE/stop.sh $OUT"
