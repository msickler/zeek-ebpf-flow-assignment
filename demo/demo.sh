#!/bin/bash
# The recorded demo: stock Zeek, then our fix, on the same pcap at the same rate, with a live per-worker view.
# Run on RX in a large terminal (at least 150 x 24). Takes about 2.5 minutes; most of it is the two 30 s replays.
#   cd ~/demo && ./demo.sh                            # mix_h2_p2 at 165,000 pps
#   PAUSE=enter ./demo.sh                             # wait for Enter between the runs (for narrating)
cd "$(dirname "$0")"
PCAP=${PCAP:-mix_h2_p2}   # the rate is the one we used in our presentation; see README
RATE=${RATE:-165000}
WORKERS=${WORKERS:-8}
DURATION=${DURATION:-30}
PAUSE=${PAUSE:-6}
PKTS="dns=1000:0,tls=1000:0,http=1000:0,ssh=1000:0,raw=1000:0"   # 75% goal: every packet costs the same
O=results/demo/$(date +%Y%m%d-%H%M%S)
P=${PCAP##*_}
FAIR=$(awk -v n="$WORKERS" 'BEGIN { printf "%.1f", 100 / n }')
SUB="workload: web mix + 2 long HTTP downloads (each ~14% of packets; fair share per worker is $FAIR%)   placement $P   $WORKERS Zeek workers"
mkdir -p "$O"
sudo true || exit 1   # ask for the password (if any) before the screen is taken over

pause() {
  if [ "$PAUSE" = enter ]; then read -r -p "$1 (press Enter) "; else echo "$1"; sleep "$PAUSE"; fi
}

clear
sudo python3 trial.py --cfg cfg.json --pcap "$PCAP" --pps "$RATE" --workers "$WORKERS" --duration "$DURATION" \
  --out "$O/stock" --live "[1/2]  STOCK ZEEK  -  kernel flow hash (AF_PACKET FANOUT_HASH)" --live-sub "$SUB" 2>&1 | tee "$O/stock.out"
echo
pause "Next: the same traffic at the same rate, with our eBPF flow placement."

clear
sudo python3 trial.py --cfg cfg.json --pcap "$PCAP" --pps "$RATE" --workers "$WORKERS" --duration "$DURATION" \
  --out "$O/fix" --steer p2c --steer-args="--cost $PKTS" \
  --live "[2/2]  OUR FIX  -  eBPF flow placement: power of two choices on recent packet load" \
  --live-sub "$SUB   (each new flow goes to the less loaded of 2 hash-picked workers; a flow never moves)" 2>&1 | tee "$O/fix.out"
echo
echo -e "\033[1m== Same traffic, same rate ($(printf "%'d" "$RATE") pps), $WORKERS workers\033[0m"
python3 compare.py "stock Zeek=$O/stock" "our fix=$O/fix"
echo
echo "results: ~/demo/$O"
