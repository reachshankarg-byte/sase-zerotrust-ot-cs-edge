#!/usr/bin/env python3
"""
Aegis Forge — Live XDP Metrics & Ban Map Viewer

Polls the kernel BPF maps and displays real-time enforcement stats.
Run this in a separate terminal while the DPI proxy + client are active.

Usage:
    python3 xdp_metrics.py              # auto-refresh every 1s
    python3 xdp_metrics.py --once       # single snapshot
    python3 xdp_metrics.py --bans       # show only active bans
"""

import argparse
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bpf_map import XDPEnforcer

G = '\033[92m'; R = '\033[91m'; Y = '\033[93m'; C = '\033[96m'
B = '\033[1m'; D = '\033[2m'; N = '\033[0m'; M = '\033[95m'
CLR = '\033[2J\033[H'

def render(xdp, iteration):
    status = xdp.status()
    metrics = xdp.get_metrics()
    bans = xdp.list_bans()
    xdp_status = xdp.get_xdp_status()

    print(CLR, end="")
    print(f"{C}╔══════════════════════════════════════════════════════════════╗{N}")
    print(f"{C}║  Aegis Forge — XDP Enforcement Monitor  #{iteration:<20}    ║{N}")
    print(f"{C}╚══════════════════════════════════════════════════════════════╝{N}")
    print()

    # Status
    if status["mode"] == "xdp_kernel":
        print(f"  {G}◉ XDP KERNEL MODE — enforcement at NIC driver{N}")
    else:
        print(f"  {Y}◉ FALLBACK MODE — XDP not loaded{N}")

    if xdp_status.get("programs"):
        for p in xdp_status["programs"]:
            print(f"    Interface: {B}{p['interface']}{N}  prog_id: {p['prog_id']}  mode: {p['mode']}")
    print()

    # Metrics
    if metrics:
        total    = metrics.get("total_pkts", 0)
        passed   = metrics.get("passed", 0)
        d_ban    = metrics.get("dropped_ban", 0)
        d_rate   = metrics.get("dropped_rate", 0)
        d_proto  = metrics.get("dropped_proto", 0)
        modbus   = metrics.get("ot_modbus", 0)
        t_bytes  = metrics.get("total_bytes", 0)

        total_dropped = d_ban + d_rate + d_proto
        drop_pct = f"{(total_dropped/total*100):.1f}" if total > 0 else "0.0"

        print(f"  {B}Packet Counters{N}")
        print(f"  ┌──────────────────┬──────────────┐")
        print(f"  │ Total packets    │ {total:>12} │")
        print(f"  │ Total bytes      │ {t_bytes:>12} │")
        print(f"  ├──────────────────┼──────────────┤")
        print(f"  │ {G}Passed{N}           │ {G}{passed:>12}{N} │")
        print(f"  │ {R}Dropped (ban){N}    │ {R}{d_ban:>12}{N} │")
        print(f"  │ {Y}Dropped (rate){N}   │ {Y}{d_rate:>12}{N} │")
        print(f"  │ {Y}Dropped (proto){N}  │ {Y}{d_proto:>12}{N} │")
        print(f"  ├──────────────────┼──────────────┤")
        print(f"  │ Drop rate        │ {drop_pct:>11}% │")
        print(f"  ├──────────────────┼──────────────┤")
        print(f"  │ {C}OT: Modbus{N}       │ {C}{modbus:>12}{N} │")
        print(f"  └──────────────────┴──────────────┘")
    else:
        print(f"  {D}No metrics available{N}")

    # Active bans
    print(f"\n  {B}Active Bans ({len(bans)}){N}")
    if bans:
        print(f"  ┌────────────────────┬──────────────┐")
        for b in bans:
            perm = "PERMANENT" if b.get("permanent") else f"{b.get('expires_in', '?')}s left"
            print(f"  │ {R}{b['ip']:<18}{N} │ {perm:>12} │")
        print(f"  └────────────────────┴──────────────┘")
        print(f"\n  {D}Verify: bpftool map dump pinned /sys/fs/bpf/aegis/ban_map{N}")
    else:
        print(f"  {D}(none){N}")

    # Ledger
    ledger_path = "aegis_ledger.jsonl"
    if os.path.exists(ledger_path):
        with open(ledger_path) as f:
            lines = f.readlines()
        print(f"\n  {B}Ledger ({len(lines)} entries){N}")
        for line in lines[-3:]:
            try:
                e = json.loads(line)
                v_color = G if e["verdict"] == "ALLOW" else R
                enf = e.get("enforcement", "")
                enf_tag = f" [{M}xdp{N}]" if enf == "xdp_kernel" else ""
                print(f"  #{e['seq']}  {v_color}{e['verdict']:<5}{N}  {e['action']:<6} "
                      f"{e['func_name']:<24} {e['decision_us']}μs  "
                      f"{D}{e['hash'][:12]}...{N}{enf_tag}")
            except (json.JSONDecodeError, KeyError):
                pass

    print(f"\n  {D}Ctrl+C to stop{N}")


def main():
    parser = argparse.ArgumentParser(description="Aegis XDP Metrics Viewer")
    parser.add_argument("--once", action="store_true", help="Single snapshot")
    parser.add_argument("--bans", action="store_true", help="Show only bans")
    parser.add_argument("--interval", type=float, default=1.0)
    args = parser.parse_args()

    xdp = XDPEnforcer()

    if args.bans:
        bans = xdp.list_bans()
        print(f"Active bans: {len(bans)}")
        for b in bans:
            print(f"  {b['ip']} {'(permanent)' if b.get('permanent') else ''}")
        return

    if args.once:
        render(xdp, 0)
        return

    i = 0
    try:
        while True:
            render(xdp, i)
            time.sleep(args.interval)
            i += 1
    except KeyboardInterrupt:
        print(f"\n  {G}Stopped.{N}")

if __name__ == "__main__":
    main()
