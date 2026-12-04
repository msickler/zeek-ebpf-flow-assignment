#!/usr/bin/env bash
# Stop what start.sh started: workers first (docker stop lets Zeek flush conn.log), then steer.py.
#   sudo ./stop.sh [OUT]
OUT=$(realpath -m "${1:-run}")
names=$(docker ps -a --format '{{.Names}}' | grep -E '^zw[0-9]+$' || true)
[ -n "$names" ] && docker stop -t 30 $names >/dev/null && docker rm -f $names >/dev/null
if [ -f "$OUT/steer.pid" ]; then
  pid=$(cat "$OUT/steer.pid")
  kill "$pid" 2>/dev/null && for _ in $(seq 20); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
  kill -9 "$pid" 2>/dev/null || true
  rm -f "$OUT/steer.pid"
fi
echo "stopped; logs in $OUT"
