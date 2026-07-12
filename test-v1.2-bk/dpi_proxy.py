#!/usr/bin/env python3
"""
Aegis Forge — DPI Proxy wired to XDP ban_map

This is the production-path DPI proxy. When it denies a Modbus transaction,
it writes the source IP directly to the kernel XDP ban_map. From that
moment, every packet from that IP is dropped at the NIC driver in ~30ns.

The proxy auto-detects whether XDP is loaded:
  - If /sys/fs/bpf/aegis/ban_map exists: writes to kernel (XDP mode)
  - If not: falls back to in-memory Python dict (dev mode)

Both paths produce identical DPI + policy + ledger behavior.
The only difference is WHERE the ban is enforced:
  - XDP mode:  ban in silicon, at the NIC driver      (~30ns per packet)
  - Fallback:  ban in Python, at the TCP accept loop   (~1ms per packet)

Usage:
    # After loading XDP:
    sudo ./scripts/xdp_load.sh enp1s0f0np0

    # Start components:
    python3 test/sim_plc_server.py --port 1502
    python3 test/dpi_proxy_xdp.py --listen-port 10502 --backend-port 1502
    python3 test/sim_modbus_client.py --port 10502 --scenario all

    # Watch XDP drops in real time:
    watch -n1 'bpftool map dump pinned /sys/fs/bpf/aegis/ban_map'
    watch -n1 'bpftool map dump pinned /sys/fs/bpf/aegis/metrics_map'
"""

import argparse
import hashlib
import json
import os
import socket
import struct
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

# Import the BPF map interface
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bpf_map import XDPEnforcer

# ─── Colors ───────────────────────────────────────────────────────────
G = '\033[92m'; R = '\033[91m'; Y = '\033[93m'; C = '\033[96m'
B = '\033[1m'; D = '\033[2m'; N = '\033[0m'; M = '\033[95m'

# ─── Modbus Function Codes ───────────────────────────────────────────
FC_NAMES = {
    0x01: "ReadCoils", 0x02: "ReadDiscreteInputs",
    0x03: "ReadHoldingRegisters", 0x04: "ReadInputRegisters",
    0x05: "WriteSingleCoil", 0x06: "WriteSingleRegister",
    0x07: "ReadExceptionStatus", 0x08: "Diagnostics",
    0x0F: "WriteMultipleCoils", 0x10: "WriteMultipleRegisters",
    0x17: "ReadWriteMultipleRegisters",
}
READ_FCS  = {0x01, 0x02, 0x03, 0x04, 0x07}
WRITE_FCS = {0x05, 0x06, 0x0F, 0x10, 0x17}

def fc_risk(fc):
    if fc in READ_FCS: return "safe"
    elif fc in {0x05, 0x06}: return "caution"
    elif fc in WRITE_FCS: return "dangerous"
    return "unknown"

# ─── Policy Engine ───────────────────────────────────────────────────
AUTHORIZED_SOURCES = {"127.0.0.1", "10.0.1.10", "10.0.1.11", "10.0.1.20", "10.0.1.30",
                      "10.10.10.2"}  # hp-z traffic-gen node
ENGINEERING_SOURCES = {"10.0.1.30"}
ALLOWED_READ_RANGES = {1: [(0, 99)], 2: [(0, 49)], 3: [(0, 199)]}
ALLOWED_WRITE_RANGES = {1: [(40, 49)], 3: [(100, 119)]}
MAINTENANCE_DAYS = {0, 1, 2, 3, 4}
MAINTENANCE_HOURS = (6, 18)

def evaluate_policy(src_ip, unit_id, func_code, start_addr, quantity):
    now = datetime.now()
    fc_name = FC_NAMES.get(func_code, f"FC_0x{func_code:02X}")
    is_write = func_code in WRITE_FCS
    end_addr = start_addr + quantity - 1 if quantity > 0 else start_addr

    if src_ip not in AUTHORIZED_SOURCES:
        return False, f"unauthorized source IP {src_ip}", "source_check"
    if unit_id not in ALLOWED_READ_RANGES:
        return False, f"unknown unit ID {unit_id}", "unit_check"
    if not is_write:
        ranges = ALLOWED_READ_RANGES.get(unit_id, [])
        in_range = any(start_addr >= lo and end_addr <= hi for lo, hi in ranges)
        if not in_range:
            return False, f"register range {start_addr}-{end_addr} outside bounds for unit {unit_id}", "read_range_check"
        return True, f"authorized read {fc_name} unit {unit_id} regs {start_addr}-{end_addr}", "read_allow"
    if src_ip not in ENGINEERING_SOURCES:
        return False, f"write {fc_name} not permitted from {src_ip} (not engineering workstation)", "write_source_check"
    if now.weekday() not in MAINTENANCE_DAYS:
        return False, f"write denied: outside maintenance days ({now.strftime('%A')})", "write_time_check"
    if not (MAINTENANCE_HOURS[0] <= now.hour < MAINTENANCE_HOURS[1]):
        return False, f"write denied: outside maintenance hours ({now.hour}:{now.minute:02d})", "write_time_check"
    ranges = ALLOWED_WRITE_RANGES.get(unit_id, [])
    if not ranges:
        return False, f"no writable registers for unit {unit_id}", "write_range_check"
    in_range = any(start_addr >= lo and end_addr <= hi for lo, hi in ranges)
    if not in_range:
        return False, f"write regs {start_addr}-{end_addr} outside bounds for unit {unit_id}", "write_range_check"
    return True, f"authorized write {fc_name} unit {unit_id} regs {start_addr}-{end_addr}", "write_allow"


# ─── SHA-256 Chained Ledger ──────────────────────────────────────────
class Ledger:
    def __init__(self, path="aegis_ledger.jsonl"):
        self.path = path
        self.seq = 0
        self.prev_hash = "0" * 64
        self.lock = threading.Lock()

    def write(self, action, src_ip, dst_ip, protocol, func_code, func_name,
              risk, unit_id, start_addr, verdict, reason, rule, decision_us,
              ban_duration=0, enforcement_mode=""):
        with self.lock:
            self.seq += 1
            entry = {
                "seq": self.seq,
                "ts": datetime.now().isoformat(),
                "prev_hash": self.prev_hash,
                "action": action,
                "src_ip": src_ip, "dst_ip": dst_ip,
                "protocol": protocol,
                "func_code": func_code, "func_name": func_name,
                "risk": risk, "unit_id": unit_id,
                "register_addr": start_addr,
                "verdict": verdict, "reason": reason,
                "policy_rule": rule, "decision_us": decision_us,
            }
            if ban_duration > 0:
                entry["ban_duration_sec"] = ban_duration
            if enforcement_mode:
                entry["enforcement"] = enforcement_mode

            raw = json.dumps(entry, sort_keys=True)
            entry["hash"] = hashlib.sha256(raw.encode()).hexdigest()
            self.prev_hash = entry["hash"]

            with open(self.path, "a") as f:
                f.write(json.dumps(entry) + "\n")
            return entry


# ═══════════════════════════════════════════════════════════════════════
#  DPI PROXY with XDP ENFORCEMENT
# ═══════════════════════════════════════════════════════════════════════

class DPIProxyXDP:
    def __init__(self, listen_port, backend_host, backend_port, ban_duration=300):
        self.listen_port = listen_port
        self.backend_host = backend_host
        self.backend_port = backend_port
        self.ban_duration = ban_duration
        self.ledger = Ledger()
        self.stats = {"total": 0, "allowed": 0, "denied": 0, "parse_errors": 0}
        self.lock = threading.Lock()

        # Initialize XDP enforcer (auto-detects kernel maps)
        self.xdp = XDPEnforcer()

    def start(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", self.listen_port))
        sock.listen(10)

        status = self.xdp.status()

        print(f"{C}╔══════════════════════════════════════════════════════════════╗{N}")
        print(f"{C}║  Aegis Forge — DPI Proxy + XDP Enforcement                  ║{N}")
        print(f"{C}╠══════════════════════════════════════════════════════════════╣{N}")
        print(f"{C}║{N}  Listen:    0.0.0.0:{self.listen_port}                                      {C}║{N}")
        print(f"{C}║{N}  Backend:   {self.backend_host}:{self.backend_port} (PLC)                              {C}║{N}")
        print(f"{C}║{N}  Ban:       {self.ban_duration}s per violation                               {C}║{N}")
        print(f"{C}╠══════════════════════════════════════════════════════════════╣{N}")

        if status["mode"] == "xdp_kernel":
            print(f"{C}║{N}  {G}◉ XDP KERNEL MODE{N}                                          {C}║{N}")
            print(f"{C}║{N}    Bans write to: {D}{status['ban_map']}{N}     {C}║{N}")
            print(f"{C}║{N}    {G}Packets dropped at NIC driver (~30ns){N}                    {C}║{N}")
        else:
            print(f"{C}║{N}  {Y}◉ FALLBACK MODE (in-memory){N}                                {C}║{N}")
            print(f"{C}║{N}    {D}Load XDP first: sudo ./scripts/xdp_load.sh{N}               {C}║{N}")

        print(f"{C}╚══════════════════════════════════════════════════════════════╝{N}")
        print()

        self._print_policy()
        print()

        try:
            while True:
                conn, addr = sock.accept()
                t = threading.Thread(target=self._handle_client, args=(conn, addr), daemon=True)
                t.start()
        except KeyboardInterrupt:
            self._print_stats()
        finally:
            sock.close()

    def _print_policy(self):
        print(f"  {B}Active zero trust policy:{N}")
        print(f"  {C}├─{N} Authorized: {', '.join(sorted(AUTHORIZED_SOURCES))}")
        print(f"  {C}├─{N} Engineering: {', '.join(sorted(ENGINEERING_SOURCES))}")
        print(f"  {C}├─{N} Read:  Unit 1 (0-99), Unit 2 (0-49), Unit 3 (0-199)")
        print(f"  {C}├─{N} Write: Unit 1 (40-49), Unit 3 (100-119)")
        print(f"  {C}├─{N} Window: Mon-Fri 06:00-18:00")
        print(f"  {C}└─{N} Default: {R}DENY{N}")

    def _handle_client(self, client_conn, client_addr):
        src_ip = client_addr[0]
        ts = time.strftime("%H:%M:%S")

        # ─── XDP BAN CHECK (connection level) ─────────────────────────
        # In XDP kernel mode, packets from banned IPs never reach us
        # (dropped at NIC driver). This check catches edge cases:
        # - Connections established before the ban
        # - SKB mode where XDP runs after TCP handshake
        # - Fallback mode (no XDP loaded)
        if self.xdp.is_banned(src_ip):
            mode_tag = f"{M}XDP_DROP{N}" if self.xdp.xdp_available else f"{R}BAN_DROP{N}"
            print(f"  {D}[{ts}]{N} {mode_tag} {src_ip} "
                  f"{D}(banned — dropped before DPI){N}")
            client_conn.close()
            return

        print(f"  {D}[{ts}]{N} {C}↓ Connection{N} from {B}{src_ip}{N}:{client_addr[1]}")

        backend_conn = None
        try:
            client_conn.settimeout(10)

            while True:
                data = client_conn.recv(512)
                if not data:
                    break
                if len(data) < 8:
                    with self.lock:
                        self.stats["parse_errors"] += 1
                    continue

                start_time = time.perf_counter()

                # ─── Parse Modbus TCP ─────────────────────────────────
                trans_id  = struct.unpack('>H', data[0:2])[0]
                proto_id  = struct.unpack('>H', data[2:4])[0]
                unit_id   = data[6]
                func_code = data[7]

                if proto_id != 0x0000:
                    continue

                fc_name = FC_NAMES.get(func_code, f"FC_0x{func_code:02X}")
                risk = fc_risk(func_code)
                start_addr = struct.unpack('>H', data[8:10])[0] if len(data) >= 12 else 0
                quantity   = struct.unpack('>H', data[10:12])[0] if len(data) >= 12 else 0

                with self.lock:
                    self.stats["total"] += 1

                # ─── Policy evaluation ────────────────────────────────
                allowed, reason, rule = evaluate_policy(
                    src_ip, unit_id, func_code, start_addr, quantity)

                elapsed_us = int((time.perf_counter() - start_time) * 1_000_000)
                ts = time.strftime("%H:%M:%S")

                if allowed:
                    with self.lock:
                        self.stats["allowed"] += 1

                    risk_str = f"{G}{risk}{N}" if risk == "safe" else f"{Y}{risk}{N}"
                    print(f"  {D}[{ts}]{N} {G}✓ ALLOW{N} {B}{fc_name}{N} "
                          f"unit={unit_id} regs={start_addr}-{start_addr+quantity-1} "
                          f"risk={risk_str} {D}({elapsed_us}μs){N}")
                    print(f"  {D}         └─ {reason}{N}")

                    if func_code in WRITE_FCS:
                        self.ledger.write(
                            "ALLOW", src_ip, self.backend_host, "modbus",
                            func_code, fc_name, risk, unit_id, start_addr,
                            "ALLOW", reason, rule, elapsed_us,
                            enforcement_mode=self.xdp.mode)

                    # Forward to PLC
                    if backend_conn is None:
                        backend_conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        backend_conn.settimeout(5)
                        backend_conn.connect((self.backend_host, self.backend_port))

                    backend_conn.send(data)
                    response = backend_conn.recv(512)
                    if response:
                        client_conn.send(response)

                else:
                    # ─── DENY: BAN in XDP + LEDGER ────────────────────
                    with self.lock:
                        self.stats["denied"] += 1

                    risk_str = f"{R}{risk}{N}" if risk == "dangerous" else f"{Y}{risk}{N}"
                    print(f"  {D}[{ts}]{N} {R}✗ DENY{N}  {B}{fc_name}{N} "
                          f"unit={unit_id} regs={start_addr}-{start_addr+quantity-1} "
                          f"risk={risk_str} {D}({elapsed_us}μs){N}")
                    print(f"  {D}         ├─ {reason}{N}")

                    # ═══ THE CRITICAL LINE: Write to XDP ban_map ═══
                    ban_ok, ban_detail = self.xdp.ban_ip(src_ip, self.ban_duration)

                    if self.xdp.xdp_available and ban_ok:
                        print(f"  {D}         ├─{N} {M}⊘ XDP BAN{N} {src_ip} → "
                              f"{M}kernel ban_map{N} for {self.ban_duration}s")
                        print(f"  {D}         │  {G}Next packet → XDP_DROP at NIC (~30ns){N}")
                        print(f"  {D}         │  {G}PLC will never see traffic from this IP{N}")
                    else:
                        print(f"  {D}         ├─{N} {R}⊘ BAN{N} {src_ip} "
                              f"for {self.ban_duration}s {D}({ban_detail}){N}")

                    # Write to ledger
                    entry = self.ledger.write(
                        "BAN", src_ip, self.backend_host, "modbus",
                        func_code, fc_name, risk, unit_id, start_addr,
                        "DENY", reason, rule, elapsed_us,
                        ban_duration=self.ban_duration,
                        enforcement_mode=self.xdp.mode)
                    print(f"  {D}         └─ Ledger #{entry['seq']}: "
                          f"{entry['hash'][:16]}...{N}")

                    break  # Close connection

        except (socket.timeout, ConnectionResetError, BrokenPipeError, OSError):
            pass
        finally:
            client_conn.close()
            if backend_conn:
                backend_conn.close()

    def _print_stats(self):
        bans = self.xdp.list_bans()
        metrics = self.xdp.get_metrics()

        print(f"\n  {B}═══ Enforcement Summary ═══{N}")
        print(f"  Mode:             {B}{self.xdp.mode}{N}")
        print(f"  DPI inspected:    {self.stats['total']}")
        print(f"  Allowed:          {G}{self.stats['allowed']}{N}")
        print(f"  Denied:           {R}{self.stats['denied']}{N}")
        print(f"  Active bans:      {len(bans)}")
        if bans:
            for b in bans:
                print(f"    {R}⊘{N} {b['ip']} {'(permanent)' if b.get('permanent') else ''}")

        if metrics:
            print(f"\n  {B}XDP Kernel Metrics:{N}")
            for k, v in sorted(metrics.items()):
                color = R if "drop" in k else G if k == "passed" else C
                print(f"    {color}{k}: {v}{N}")

        print(f"\n  Ledger: {self.ledger.seq} entries → {self.ledger.path}")


def main():
    parser = argparse.ArgumentParser(description="Aegis DPI Proxy + XDP Enforcement")
    parser.add_argument("--listen-port", type=int, default=10502)
    parser.add_argument("--backend-host", default="127.0.0.1")
    parser.add_argument("--backend-port", type=int, default=1502)
    parser.add_argument("--ban-duration", type=int, default=300)
    args = parser.parse_args()

    proxy = DPIProxyXDP(args.listen_port, args.backend_host,
                        args.backend_port, args.ban_duration)
    proxy.start()

if __name__ == "__main__":
    main()
