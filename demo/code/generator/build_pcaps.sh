#!/usr/bin/env bash
# Build the pcaps the demo uses. Runs on the generator
# (TX). Skips files that exist.
#   build_pcaps.sh OUT_DIR RX_MAC TX_MAC
#   mix_web    Web mix: DNS 40%, TLS 1.3 35%, TLS 1.2 10%, HTTP 10%, raw TCP 4%, SSH 1% of flows
#   mix_h2_p2  mix_web + 2 long cleartext HTTP downloads, each 20% of the mix's packet rate (address set 2,
#              seed 2).
set -uo pipefail
out=$1 rx=$2 tx=$3
cd "$(dirname "$0")"
mkdir -p "$out"
ok=1
[ -s "$out/mix_web.pcap" ] || python3 make_pcaps.py --out-dir "$out" --dst-mac "$rx" --src-mac "$tx" --only mix_web || ok=0
for p in 2; do
  n=mix_h2_p$p
  if [ -s "$out/$n.pcap" ]; then echo "have $n"; continue; fi
  python3 add_downloads.py "$out/mix_web.pcap" "$out/$n.tmp" 2 0.20 --kind http --place $p --seed $p \
    && mv "$out/$n.tmp" "$out/$n.pcap" && echo "built $n" || ok=0
done
[ $ok = 1 ] && echo DONE || echo FAILED
