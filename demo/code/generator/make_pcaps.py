#!/usr/bin/env python3
"""Generate the preset pcaps (gen/presets.py) and their NAME.pcap.json sidecars, for tcpreplay on TX.

  make_pcaps.py --out-dir pcaps --dst-mac <RX NIC MAC>                  # every preset, ~1M packets each
  make_pcaps.py --out-dir /tmp/p --dst-mac 02:00:00:00:00:02 --scale 0.02 --only mix_web skew_s4
  make_pcaps.py --list
"""
import argparse
import os
import sys

from gen import build, presets


def main(argv=None):
    names = sorted(presets.presets())
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--list", action="store_true", help="print the preset names and exit")
    parser.add_argument("--out-dir")
    parser.add_argument("--dst-mac", help="receiver NIC MAC (all packets use it)")
    parser.add_argument("--src-mac", default="02:00:00:00:00:01", help="generator NIC MAC")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--nominal-pps", type=int, default=100_000, help="pcap timestamp spacing")
    parser.add_argument("--scale", type=float, default=1.0, help="shrink packet counts for local runs")
    parser.add_argument("--only", nargs="+", choices=names, metavar="NAME", help="presets to build (default: all)")
    args = parser.parse_args(argv)
    if args.list:
        print("\n".join(names))
        return 0
    if not (args.out_dir and args.dst_mac):
        parser.error("--out-dir and --dst-mac are required to build")
    os.makedirs(args.out_dir, exist_ok=True)
    for name in args.only or names:
        meta = build.build(name, args.out_dir, args.scale, args.seed, args.dst_mac, args.src_mac, args.nominal_pps)
        print(f"{name}: {meta['flows']} flows, {meta['packets']} packets, avg frame {meta['avg_frame']} B")
    return 0


if __name__ == "__main__":
    sys.exit(main())
