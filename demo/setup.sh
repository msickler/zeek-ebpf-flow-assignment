#!/usr/bin/env bash
# Installs into ~/demo and builds only the demo's pcaps (mix_web, mix_h2_p2). Safe to re-run.
# steer.py comes from ../ebpf_zeek/ (the only copy in public/).
#   ./setup.sh TX_USER@HOST RX_USER@HOST
# Needs: passwordless ssh + sudo on both nodes (Ubuntu 22.04, c8220, one 10 GbE experiment link, 10.10.*.*).
# Result:
#   TX  ~/demo/generator/   traffic generator; pcaps in /var/tmp/zeek-pcaps (on disk: /dev/shm is wiped by
#                           logind when you log out)
#   RX  ~/demo/             trial.py, live.py, steer.py, demo.sh, compare.py, cfg.json
#   RX  ~/demo/results/     where trial.py and demo.sh write
set -euo pipefail
[ $# -eq 2 ] || { echo "usage: $0 TX_USER@HOST RX_USER@HOST" >&2; exit 2; }
TX=$1 RX=$2
HERE=$(cd "$(dirname "$0")" && pwd)
PCAPS=/var/tmp/zeek-pcaps
IMAGE=zeek/zeek:9.0.1
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=20 -o StrictHostKeyChecking=accept-new)
step() { printf '\n=== %s\n' "$*"; }
on() { local h=$1; shift; "${SSH[@]}" "$h" "f=\$(mktemp); cat >\$f; bash \$f $* </dev/null; rc=\$?; rm -f \$f; exit \$rc"; }

step "sudo, linger, OS"
for h in "$TX" "$RX"; do
  on "$h" <<'EOF'
set -e
sudo -n true
sudo -n loginctl enable-linger "$USER"      # keep tmux sessions alive after logout
. /etc/os-release; echo "$(hostname -s): $PRETTY_NAME, $(nproc) cpus, $(lscpu | sed -n 's/^Model name: *//p')"
EOF
done

# Prints IFACE MAC NUMA for the experiment interface (10.10.*.*).
nic() { on "$1" <<'EOF'
set -e
i=$(ip -br -4 addr | awk '$3 ~ /^10\.10\./ {print $1; exit}')
[ -n "$i" ] || { echo "no 10.10.* interface" >&2; exit 1; }
n=$(cat /sys/class/net/$i/device/numa_node); [ "$n" -ge 0 ] || n=0
echo "$i $(cat /sys/class/net/$i/address) $n"
EOF
}
step "experiment-link NICs"
read -r TXI TXMAC TXNUMA <<<"$(nic "$TX")"
read -r RXI RXMAC RXNUMA <<<"$(nic "$RX")"
echo "TX $TXI $TXMAC numa $TXNUMA"; echo "RX $RXI $RXMAC numa $RXNUMA"

# One hyperthread per physical core on a NUMA node, in core order.
cores() { on "$1" "$2" <<'EOF'
lscpu -p=CPU,CORE,NODE | grep -v '^#' | awk -F, -v n="$1" '$3 == n && !seen[$2]++ {print $1}' | paste -sd,
EOF
}
TXCORES=$(cores "$TX" "$TXNUMA"); RXCORES=$(cores "$RX" "$RXNUMA")
TXCPUS=$(echo "$TXCORES" | cut -d, -f3,4)   # tcpreplay: 2 cores, skipping the first two (OS)
IRQCPU=$(echo "$RXCORES" | cut -d, -f1)     # NIC interrupts: first core
STEERCPU=$(echo "$RXCORES" | cut -d, -f2)   # steer.py's user-space agent: second core
WCPUS=$(echo "$RXCORES" | cut -d, -f3-10)   # up to 8 Zeek workers, one physical core each
echo "TX tcpreplay cpus $TXCPUS; RX irq $IRQCPU, steer agent $STEERCPU, workers $WCPUS"
[ "$(echo "$WCPUS" | tr , '\n' | wc -l)" -ge 8 ] || { echo "fewer than 8 worker cores on RX's NUMA node" >&2; exit 1; }

step "packages"
on "$TX" <<'EOF'
set -e
sudo -n apt-get update -qq
sudo -n DEBIAN_FRONTEND=noninteractive apt-get install -y -qq tcpreplay ethtool tmux python3 >/dev/null
tcpreplay --version 2>&1 | head -1
EOF
on "$RX" "$IMAGE" <<'EOF'
set -e
sudo -n apt-get update -qq
sudo -n DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io ethtool tmux python3 \
    bpfcc-tools python3-bpfcc "linux-headers-$(uname -r)" linux-tools-common "linux-tools-$(uname -r)" >/dev/null
sudo -n systemctl enable --now docker >/dev/null
sudo -n docker pull -q "$1" >/dev/null
sudo -n docker run --rm --entrypoint zeek "$1" --version
EOF

step "connection tracking off on RX's experiment NIC"
# Docker loads nf_conntrack. Millions of replayed flows fill its table, after which the kernel drops every new
# connection (ssh, DNS) and the node looks dead. Zeek captures before netfilter, so this changes nothing it sees.
# trial.py re-applies this before every trial (iptables rules do not survive a reboot).
on "$RX" "$RXI" <<'EOF'
sudo -n iptables -t raw -C PREROUTING -i "$1" -j CT --notrack 2>/dev/null || sudo -n iptables -t raw -I PREROUTING -i "$1" -j CT --notrack
sudo -n iptables -t raw -C OUTPUT -o "$1" -j CT --notrack 2>/dev/null || sudo -n iptables -t raw -I OUTPUT -o "$1" -j CT --notrack
echo 1048576 | sudo -n tee /proc/sys/net/netfilter/nf_conntrack_max >/dev/null 2>&1 || true
sudo -n iptables -t raw -S | grep notrack
EOF

step "code"
export COPYFILE_DISABLE=1   # no macOS metadata files in the tarballs
tar czf - --no-xattrs -C "$HERE/code" --exclude=__pycache__ generator \
  | "${SSH[@]}" "$TX" 'mkdir -p ~/demo && tar xzf - -C ~/demo && echo "TX: copied generator"'
tar czf - --no-xattrs -C "$HERE" --exclude=__pycache__ --exclude=results --exclude=code/generator code demo.sh compare.py \
    -C "$HERE/../ebpf_zeek" steer.py \
  | "${SSH[@]}" "$RX" 'mkdir -p ~/demo/results && cd ~/demo && tar xzf - && mv code/*.py . && rm -rf code &&
      chmod +x *.sh && echo "RX: copied demo"'

step "RX root -> TX ssh (authorized_keys2: CloudLab rewrites authorized_keys)"
PUB=$(on "$RX" <<'EOF'
sudo -n test -f /root/.ssh/id_ed25519 || sudo -n ssh-keygen -q -t ed25519 -N "" -f /root/.ssh/id_ed25519
sudo -n cat /root/.ssh/id_ed25519.pub
EOF
)
echo "$PUB" | "${SSH[@]}" "$TX" 'k=$(cat); mkdir -p ~/.ssh; touch ~/.ssh/authorized_keys2; grep -qxF "$k" ~/.ssh/authorized_keys2 || echo "$k" >>~/.ssh/authorized_keys2'
TXHOST=${TX#*@}
TXIP=$("${SSH[@]}" "$TX" "getent ahostsv4 $TXHOST | awk '{print \$1; exit}'")
on "$RX" "$TXIP" "$TXHOST" "$TX" <<'EOF'
set -e
grep -q " $2\$" /etc/hosts || echo "$1 $2" | sudo -n tee -a /etc/hosts >/dev/null
sudo -n ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new "$3" 'sudo -n true' && echo "root on RX -> $3: ok"
EOF

step "cfg.json on RX (read by trial.py)"
RXHOME=$("${SSH[@]}" "$RX" 'echo $HOME')
cat <<EOF | "${SSH[@]}" "$RX" 'cat > ~/demo/cfg.json; cat ~/demo/cfg.json'
{"tx_host": "$TX", "tx_iface": "$TXI", "tx_cpus": "$TXCPUS", "tx_pcap_dir": "$PCAPS", "tx_use_limit": true,
 "rx_iface": "$RXI", "zeek_image": "$IMAGE", "ring": 4096,
 "worker_cpus": "$WCPUS", "irq_cpu": "$IRQCPU", "steer_cpu": "$STEERCPU", "numa": "$RXNUMA",
 "zeek_ncores": 2, "results_dir": "$RXHOME/demo/results", "loss_threshold": 0.0, "warmup_s": 5, "cooldown_s": 2}
EOF

step "pcaps on TX (tmux session 'pcaps', about 5 min)"
"${SSH[@]}" "$TX" "tmux has-session -t pcaps 2>/dev/null || tmux new -d -s pcaps 'bash ~/demo/generator/build_pcaps.sh $PCAPS $RXMAC $TXMAC > ~/pcaps.log 2>&1'"
until "${SSH[@]}" "$TX" "grep -q '^DONE\|^FAILED' ~/pcaps.log 2>/dev/null"; do sleep 20; done
"${SSH[@]}" "$TX" "grep -v '^elephant' ~/pcaps.log | tail -5; ls -la $PCAPS/*.pcap"
"${SSH[@]}" "$TX" "grep -q '^DONE' ~/pcaps.log"
echo "setup done: $TX -> $RX. Next: ssh $RX, then  cd ~/demo && ./demo.sh  (see README.md)."
