#!/usr/bin/env python3
"""
Aegis Forge — Multi-Protocol DPI Proxy (Modbus TCP + BACnet/IP)

Enforces zero trust policy on BOTH protocols simultaneously:
    - Modbus TCP (port 10503) — manufacturing PLCs, motor drives
    - BACnet/IP (UDP port 47809) — data center BMS, HVAC, UPS

Both protocols share the same XDP ban_map, OPA policy engine,
and SHA-256 audit ledger.

Usage:
    # Terminal 1: PLC + BMS simulators
    python3 sim_plc_server.py --port 1502 &
    python3 sim_bms_server.py --port 47808 &

    # Terminal 2: Multi-protocol DPI proxy
    python3 dpi_multi_proxy.py

    # Terminal 3: Test Modbus
    python3 sim_modbus_client.py --target 127.0.0.1 --port 10503 --scenario all

    # Terminal 4: Test BACnet
    python3 sim_bms_client.py --target 127.0.0.1 --port 47809 --scenario all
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

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bpf_map import XDPEnforcer
from bacnet_parser import (
    parse_bacnet_ip, PDUType, CONFIRMED_SERVICES, UNCONFIRMED_SERVICES,
    OBJECT_TYPES, is_write_service, service_risk
)

# ─── Colors ───────────────────────────────────────────────────────────
G = '\033[92m'; R = '\033[91m'; Y = '\033[93m'; C = '\033[96m'
B = '\033[1m'; D = '\033[2m'; N = '\033[0m'; M = '\033[95m'

# ═══════════════════════════════════════════════════════════════════════
#  MODBUS POLICY (same as before)
# ═══════════════════════════════════════════════════════════════════════
FC_NAMES = {0x01:"ReadCoils",0x02:"ReadDiscreteInputs",0x03:"ReadHoldingRegisters",
            0x04:"ReadInputRegisters",0x05:"WriteSingleCoil",0x06:"WriteSingleRegister",
            0x08:"Diagnostics",0x0F:"WriteMultipleCoils",0x10:"WriteMultipleRegisters"}
READ_FCS = {0x01,0x02,0x03,0x04,0x07}
WRITE_FCS = {0x05,0x06,0x0F,0x10,0x17}

MODBUS_AUTHORIZED = {"127.0.0.1","10.0.1.10","10.0.1.11","10.0.1.20","10.0.1.30","10.10.10.2"}
MODBUS_ENGINEERING = {"10.0.1.30"}
MODBUS_READ_RANGES = {1:[(0,99)], 2:[(0,49)], 3:[(0,199)]}
MODBUS_WRITE_RANGES = {1:[(40,49)], 3:[(100,119)]}

def modbus_policy(src_ip, unit_id, fc, start_addr, qty):
    end_addr = start_addr + qty - 1 if qty > 0 else start_addr
    is_write = fc in WRITE_FCS
    if src_ip not in MODBUS_AUTHORIZED:
        return False, f"unauthorized source {src_ip}", "modbus_source"
    if unit_id not in MODBUS_READ_RANGES:
        return False, f"unknown unit {unit_id}", "modbus_unit"
    if not is_write:
        ranges = MODBUS_READ_RANGES.get(unit_id, [])
        if not any(start_addr >= lo and end_addr <= hi for lo, hi in ranges):
            return False, f"regs {start_addr}-{end_addr} out of range", "modbus_read_range"
        return True, f"authorized read unit {unit_id}", "modbus_allow"
    if src_ip not in MODBUS_ENGINEERING:
        return False, f"write not permitted (not engineering)", "modbus_write_src"
    now = datetime.now()
    if now.weekday() > 4 or not (6 <= now.hour < 18):
        return False, f"outside maintenance window", "modbus_write_time"
    ranges = MODBUS_WRITE_RANGES.get(unit_id, [])
    if not ranges or not any(start_addr >= lo and end_addr <= hi for lo, hi in ranges):
        return False, f"write regs {start_addr}-{end_addr} out of range", "modbus_write_range"
    return True, f"authorized write unit {unit_id}", "modbus_write_allow"

# ═══════════════════════════════════════════════════════════════════════
#  BACNET POLICY
# ═══════════════════════════════════════════════════════════════════════
BACNET_AUTHORIZED = {"127.0.0.1","10.0.1.10","10.0.1.20","10.0.1.40","10.10.10.2"}
BACNET_ENGINEERING = {"10.0.1.40"}  # BMS engineering workstation

# Safe confirmed services (read-only)
BACNET_SAFE = {12, 14, 26, 3, 4, 29, 5, 1, 28}
# Dangerous (write state)
BACNET_WRITE = {15, 16, 7, 8, 9, 10, 11}
# Critical (device control — never allow without explicit override)
BACNET_CRITICAL = {17, 20, 27}

def bacnet_policy(src_ip, pdu_type, service_choice, obj_type=None, obj_instance=None):
    if src_ip not in BACNET_AUTHORIZED:
        return False, f"unauthorized source {src_ip}", "bacnet_source"

    # Unconfirmed requests (WhoIs, IAm, etc.) — generally safe
    if pdu_type == PDUType.UNCONFIRMED_REQUEST:
        return True, f"unconfirmed request allowed", "bacnet_unconfirmed"

    # ACKs and responses — always pass
    if pdu_type in (PDUType.SIMPLE_ACK, PDUType.COMPLEX_ACK, PDUType.ERROR):
        return True, "response passthrough", "bacnet_response"

    # Confirmed requests
    if pdu_type == PDUType.CONFIRMED_REQUEST:
        # Critical services — ALWAYS DENY (no maintenance window exception)
        if service_choice in BACNET_CRITICAL:
            svc = CONFIRMED_SERVICES.get(service_choice, f"Service_{service_choice}")
            return False, f"{svc} is a critical operation — always denied", "bacnet_critical"

        # Write services — engineering only + maintenance window
        if service_choice in BACNET_WRITE:
            svc = CONFIRMED_SERVICES.get(service_choice, f"Service_{service_choice}")
            if src_ip not in BACNET_ENGINEERING:
                return False, f"{svc} not permitted (not BMS engineering)", "bacnet_write_src"
            now = datetime.now()
            if now.weekday() > 4 or not (6 <= now.hour < 18):
                return False, f"{svc} outside maintenance window", "bacnet_write_time"
            return True, f"authorized {svc} from engineering", "bacnet_write_allow"

        # Safe services (reads, subscriptions)
        if service_choice in BACNET_SAFE:
            return True, "authorized read", "bacnet_read"

        # Unknown service — deny by default
        return False, f"unknown service {service_choice}", "bacnet_unknown"

    return False, "unknown PDU type", "bacnet_default"


# ═══════════════════════════════════════════════════════════════════════
#  LEDGER (shared by both protocols)
# ═══════════════════════════════════════════════════════════════════════
class Ledger:
    def __init__(self, path="aegis_ledger.jsonl"):
        self.path, self.seq, self.prev_hash = path, 0, "0" * 64
        self.lock = threading.Lock()

    def write(self, **kwargs):
        with self.lock:
            self.seq += 1
            entry = {"seq": self.seq, "ts": datetime.now().isoformat(),
                     "prev_hash": self.prev_hash, **kwargs}
            raw = json.dumps(entry, sort_keys=True)
            entry["hash"] = hashlib.sha256(raw.encode()).hexdigest()
            self.prev_hash = entry["hash"]
            with open(self.path, "a") as f:
                f.write(json.dumps(entry) + "\n")
            return entry


# ═══════════════════════════════════════════════════════════════════════
#  MULTI-PROTOCOL DPI PROXY
# ═══════════════════════════════════════════════════════════════════════

class MultiProtocolProxy:
    def __init__(self, modbus_port, modbus_backend, bacnet_port, bacnet_backend, ban_duration):
        self.modbus_port = modbus_port
        self.modbus_backend = modbus_backend
        self.bacnet_listen_port = bacnet_port
        self.bacnet_backend_port = bacnet_backend
        self.ban_duration = ban_duration
        self.xdp = XDPEnforcer()
        self.ledger = Ledger()
        self.stats = {"modbus_total":0,"modbus_allow":0,"modbus_deny":0,
                      "bacnet_total":0,"bacnet_allow":0,"bacnet_deny":0}
        self.lock = threading.Lock()

    def start(self):
        status = self.xdp.status()
        mode_str = f"{G}◉ XDP KERNEL MODE{N}" if status["mode"] == "xdp_kernel" else f"{Y}◉ FALLBACK MODE{N}"

        print(f"{C}╔══════════════════════════════════════════════════════════════════╗{N}")
        print(f"{C}║  Aegis Forge — Multi-Protocol DPI Proxy + XDP Enforcement       ║{N}")
        print(f"{C}╠══════════════════════════════════════════════════════════════════╣{N}")
        print(f"{C}║{N}  Modbus TCP: 0.0.0.0:{self.modbus_port} → backend {self.modbus_backend[0]}:{self.modbus_backend[1]}          {C}║{N}")
        print(f"{C}║{N}  BACnet/IP:  UDP 0.0.0.0:{self.bacnet_listen_port} → backend UDP {self.bacnet_backend_port}             {C}║{N}")
        print(f"{C}║{N}  {mode_str}                                                {C}║{N}")
        print(f"{C}║{N}  Ban: {self.ban_duration}s | Ledger: SHA-256 chained                          {C}║{N}")
        print(f"{C}╚══════════════════════════════════════════════════════════════════╝{N}")
        print()

        # Start Modbus handler (TCP)
        modbus_thread = threading.Thread(target=self._run_modbus, daemon=True)
        modbus_thread.start()

        # Start BACnet handler (UDP)
        bacnet_thread = threading.Thread(target=self._run_bacnet, daemon=True)
        bacnet_thread.start()

        print(f"  {G}✓{N} Modbus DPI listening on TCP :{self.modbus_port}")
        print(f"  {G}✓{N} BACnet DPI listening on UDP :{self.bacnet_listen_port}")
        print()

        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            self._print_stats()

    # ─── MODBUS TCP HANDLER ───────────────────────────────────────────
    def _run_modbus(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", self.modbus_port))
        sock.listen(10)
        while True:
            conn, addr = sock.accept()
            threading.Thread(target=self._handle_modbus, args=(conn, addr), daemon=True).start()

    def _handle_modbus(self, client, addr):
        src_ip = addr[0]
        ts = time.strftime("%H:%M:%S")

        if self.xdp.is_banned(src_ip):
            tag = f"{M}XDP_DROP{N}" if self.xdp.xdp_available else f"{R}BAN_DROP{N}"
            print(f"  {D}[{ts}]{N} {tag} [MODBUS] {src_ip}")
            client.close()
            return

        print(f"  {D}[{ts}]{N} {C}↓ Modbus{N} from {B}{src_ip}{N}")
        backend = None
        try:
            client.settimeout(10)
            while True:
                data = client.recv(512)
                if not data or len(data) < 8:
                    break
                t0 = time.perf_counter()
                unit_id, fc = data[6], data[7]
                start_addr = struct.unpack('>H', data[8:10])[0] if len(data) >= 12 else 0
                qty = struct.unpack('>H', data[10:12])[0] if len(data) >= 12 else 0
                fc_name = FC_NAMES.get(fc, f"FC_0x{fc:02X}")
                with self.lock: self.stats["modbus_total"] += 1

                allowed, reason, rule = modbus_policy(src_ip, unit_id, fc, start_addr, qty)
                us = int((time.perf_counter()-t0)*1e6)
                ts = time.strftime("%H:%M:%S")

                if allowed:
                    with self.lock: self.stats["modbus_allow"] += 1
                    risk = "safe" if fc in READ_FCS else "caution"
                    print(f"  {D}[{ts}]{N} {G}✓{N} [MODBUS] {fc_name} unit={unit_id} {D}({us}μs){N}")
                    if backend is None:
                        backend = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        backend.settimeout(5)
                        backend.connect(self.modbus_backend)
                    backend.send(data)
                    resp = backend.recv(512)
                    if resp: client.send(resp)
                else:
                    with self.lock: self.stats["modbus_deny"] += 1
                    print(f"  {D}[{ts}]{N} {R}✗{N} [MODBUS] {fc_name} unit={unit_id} {D}({us}μs){N}")
                    print(f"  {D}         ├─ {reason}{N}")
                    ok, detail = self.xdp.ban_ip(src_ip, self.ban_duration)
                    ban_tag = f"{M}XDP BAN{N}" if self.xdp.xdp_available and ok else f"{R}BAN{N}"
                    print(f"  {D}         ├─{N} {ban_tag} {src_ip} for {self.ban_duration}s")
                    entry = self.ledger.write(action="BAN", src_ip=src_ip, protocol="modbus",
                        func=fc_name, verdict="DENY", reason=reason, rule=rule,
                        decision_us=us, ban_duration=self.ban_duration, enforcement=self.xdp.mode)
                    print(f"  {D}         └─ Ledger #{entry['seq']}: {entry['hash'][:16]}...{N}")
                    break
        except (socket.timeout, ConnectionResetError, BrokenPipeError, OSError):
            pass
        finally:
            client.close()
            if backend: backend.close()

    # ─── BACNET/IP HANDLER (UDP) ──────────────────────────────────────
    def _run_bacnet(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", self.bacnet_listen_port))

        # Backend socket for forwarding to BMS simulator
        backend = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        backend.settimeout(2)

        while True:
            data, addr = sock.recvfrom(1500)
            src_ip = addr[0]
            t0 = time.perf_counter()
            ts = time.strftime("%H:%M:%S")

            if self.xdp.is_banned(src_ip):
                tag = f"{M}XDP_DROP{N}" if self.xdp.xdp_available else f"{R}BAN_DROP{N}"
                print(f"  {D}[{ts}]{N} {tag} [BACnet] {src_ip}")
                continue

            req = parse_bacnet_ip(data, src_ip, addr[1])
            if not req:
                continue

            with self.lock: self.stats["bacnet_total"] += 1

            allowed, reason, rule = bacnet_policy(
                src_ip, req.pdu_type, req.service_choice,
                req.object_type, req.object_instance)

            us = int((time.perf_counter()-t0)*1e6)
            risk = req.risk

            if allowed:
                with self.lock: self.stats["bacnet_allow"] += 1
                risk_c = G if risk == "safe" else Y if risk == "discovery" else R
                obj_str = ""
                if req.object_type is not None:
                    obj_str = f" {OBJECT_TYPES.get(req.object_type, '?')}:{req.object_instance}"
                print(f"  {D}[{ts}]{N} {G}✓{N} [BACnet] {req.service_name}{obj_str} "
                      f"risk={risk_c}{risk}{N} {D}({us}μs){N}")

                # Forward to BMS backend
                backend.sendto(data, ("127.0.0.1", self.bacnet_backend_port))
                try:
                    resp, _ = backend.recvfrom(1500)
                    sock.sendto(resp, addr)
                except socket.timeout:
                    pass

                # Log writes
                if req.is_write:
                    self.ledger.write(action="ALLOW", src_ip=src_ip, protocol="bacnet",
                        func=req.service_name, verdict="ALLOW", reason=reason,
                        rule=rule, decision_us=us, enforcement=self.xdp.mode)
            else:
                with self.lock: self.stats["bacnet_deny"] += 1
                print(f"  {D}[{ts}]{N} {R}✗{N} [BACnet] {req.service_name} "
                      f"risk={R}{risk}{N} {D}({us}μs){N}")
                print(f"  {D}         ├─ {reason}{N}")
                ok, detail = self.xdp.ban_ip(src_ip, self.ban_duration)
                ban_tag = f"{M}XDP BAN{N}" if self.xdp.xdp_available and ok else f"{R}BAN{N}"
                print(f"  {D}         ├─{N} {ban_tag} {src_ip} for {self.ban_duration}s")
                entry = self.ledger.write(action="BAN", src_ip=src_ip, protocol="bacnet",
                    func=req.service_name, risk=risk, verdict="DENY", reason=reason,
                    rule=rule, decision_us=us, ban_duration=self.ban_duration,
                    enforcement=self.xdp.mode)
                print(f"  {D}         └─ Ledger #{entry['seq']}: {entry['hash'][:16]}...{N}")

    def _print_stats(self):
        bans = self.xdp.list_bans()
        print(f"\n  {B}═══ Multi-Protocol Enforcement Summary ═══{N}")
        print(f"  {C}Modbus TCP:{N}  {self.stats['modbus_total']} inspected | "
              f"{G}{self.stats['modbus_allow']} allowed{N} | {R}{self.stats['modbus_deny']} denied{N}")
        print(f"  {C}BACnet/IP:{N}   {self.stats['bacnet_total']} inspected | "
              f"{G}{self.stats['bacnet_allow']} allowed{N} | {R}{self.stats['bacnet_deny']} denied{N}")
        print(f"  Active bans: {len(bans)}  |  Ledger: {self.ledger.seq} entries")
        print(f"  Mode: {B}{self.xdp.mode}{N}")


def main():
    parser = argparse.ArgumentParser(description="Aegis Multi-Protocol DPI Proxy")
    parser.add_argument("--modbus-port", type=int, default=10503)
    parser.add_argument("--modbus-backend", default="127.0.0.1:1502")
    parser.add_argument("--bacnet-port", type=int, default=47809)
    parser.add_argument("--bacnet-backend", type=int, default=47808)
    parser.add_argument("--ban-duration", type=int, default=30)
    args = parser.parse_args()

    mb_host, mb_port = args.modbus_backend.split(":")
    proxy = MultiProtocolProxy(
        args.modbus_port, (mb_host, int(mb_port)),
        args.bacnet_port, args.bacnet_backend,
        args.ban_duration)
    proxy.start()

if __name__ == "__main__":
    main()
