#!/usr/bin/env python3
"""
Aegis Forge Edge — Modbus TCP Traffic Simulator

Generates realistic Modbus TCP traffic for testing the DPI engine.
Simulates both legitimate HMI reads and malicious write attempts.

Usage:
    python3 sim_modbus_client.py --target 127.0.0.1 --port 10502 --scenario all
"""

import argparse
import socket
import struct
import time
import sys

MODBUS_PORT = 502

G = '\033[92m'; R = '\033[91m'; Y = '\033[93m'; C = '\033[96m'
B = '\033[1m'; D = '\033[2m'; N = '\033[0m'

def build_modbus_tcp(transaction_id, unit_id, function_code, data):
    pdu = bytes([function_code]) + data
    length = len(pdu) + 1
    mbap = struct.pack('>HHHB', transaction_id, 0x0000, length, unit_id)
    return mbap + pdu

def build_read_holding(trans_id, unit_id, start_addr, quantity):
    data = struct.pack('>HH', start_addr, quantity)
    return build_modbus_tcp(trans_id, unit_id, 0x03, data)

def build_write_single(trans_id, unit_id, addr, value):
    data = struct.pack('>HH', addr, value)
    return build_modbus_tcp(trans_id, unit_id, 0x06, data)

def build_write_multiple(trans_id, unit_id, start_addr, values):
    quantity = len(values)
    byte_count = quantity * 2
    data = struct.pack('>HHB', start_addr, quantity, byte_count)
    for v in values:
        data += struct.pack('>H', v)
    return build_modbus_tcp(trans_id, unit_id, 0x10, data)

def send_frame(sock, frame, label):
    try:
        sock.send(frame)
        resp = sock.recv(256)
        if not resp:
            print(f"  {R}✗{N} {label}: {R}Connection closed by proxy (DENIED){N}")
            return False
        fc = resp[7] if len(resp) > 7 else 0
        if fc & 0x80:
            exc = resp[8] if len(resp) > 8 else 0
            print(f"  {Y}△{N} {label}: Exception (code {exc})")
        else:
            # Parse response values for reads
            if fc == 0x03 and len(resp) > 9:
                byte_count = resp[8]
                values = []
                for i in range(byte_count // 2):
                    val = struct.unpack('>H', resp[9 + i*2 : 11 + i*2])[0]
                    values.append(val)
                vals_str = str(values[:5])
                if len(values) > 5:
                    vals_str = vals_str[:-1] + ", ...]"
                print(f"  {G}✓{N} {label}: {G}OK{N} → {D}{vals_str}{N}")
            else:
                print(f"  {G}✓{N} {label}: {G}OK{N} ({len(resp)} bytes)")
        return True
    except ConnectionResetError:
        print(f"  {R}✗{N} {label}: {R}Connection RESET by proxy (DENIED + BANNED){N}")
        return False
    except BrokenPipeError:
        print(f"  {R}✗{N} {label}: {R}Pipe broken (IP BANNED){N}")
        return False
    except socket.timeout:
        print(f"  {R}✗{N} {label}: {Y}Timeout{N}")
        return False

def scenario_legitimate_reads(target, port):
    print(f"\n{B}═══ Scenario 1: Legitimate HMI Reads ═══{N}")
    print(f"  Source: 127.0.0.1 (authorized) → {target}:{port}")
    print(f"  Expected: {G}ALL ALLOWED{N}")
    print()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5)
    try:
        sock.connect((target, port))
        send_frame(sock, build_read_holding(1, 1, 0, 10),
                   "Read temperature regs 0-9 (unit 1)")
        time.sleep(0.1)
        send_frame(sock, build_read_holding(2, 2, 0, 10),
                   "Read pressure regs 0-9 (unit 2)")
        time.sleep(0.1)
        send_frame(sock, build_read_holding(3, 3, 0, 20),
                   "Read motor regs 0-19 (unit 3)")
    except ConnectionRefusedError:
        print(f"  {R}✗ Connection refused (is the DPI proxy running?){N}")
    finally:
        sock.close()

def scenario_unauthorized_write(target, port):
    print(f"\n{B}═══ Scenario 2: Unauthorized Write Attempt ═══{N}")
    print(f"  Source: 127.0.0.1 → {target}:{port}")
    print(f"  Attack: WriteMultipleRegisters (0x10) — {R}DANGEROUS{N}")
    print(f"  Expected: {R}DENIED + IP BANNED{N}")
    print()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5)
    try:
        sock.connect((target, port))
        # This will be denied because 127.0.0.1 is authorized but NOT an engineering source
        # (only 10.0.1.30 is engineering)
        result = send_frame(sock, build_write_single(10, 1, 40, 999),
                   "Write temp setpoint reg 40 = 999")
        if result:
            # If first write somehow passed, try a more dangerous one
            time.sleep(0.1)
            send_frame(sock, build_write_multiple(11, 3, 100, [0, 0, 0, 0]),
                       "Write motor regs 100-103 = zeros")
    except ConnectionRefusedError:
        print(f"  {R}✗ Connection refused (is the DPI proxy running?){N}")
    except (ConnectionResetError, BrokenPipeError):
        print(f"  {R}✗ Connection killed by proxy (DENIED){N}")
    finally:
        sock.close()

def scenario_banned_retry(target, port):
    print(f"\n{B}═══ Scenario 3: Banned IP Retry (XDP Wire-Speed Drop) ═══{N}")
    print(f"  Source: 127.0.0.1 (now BANNED from Scenario 2)")
    print(f"  Expected: {R}INSTANT DROP — packet never reaches DPI{N}")
    print()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(3)
    try:
        sock.connect((target, port))
        send_frame(sock, build_read_holding(20, 1, 0, 5),
                   "Read attempt from banned IP")
    except ConnectionRefusedError:
        print(f"  {R}✗ Connection refused — IP banned at kernel level{N}")
    except (ConnectionResetError, BrokenPipeError):
        print(f"  {R}✗ Connection immediately killed — XDP_DROP{N}")
    except socket.timeout:
        print(f"  {R}✗ No response — traffic silently dropped{N}")
    finally:
        sock.close()

    print()
    print(f"  {C}This is the key differentiator:{N}")
    print(f"  {C}  Visibility vendors (Claroty, Dragos): would DETECT this{N}")
    print(f"  {C}  Aegis Forge: ENFORCES — packet dropped at NIC driver level{N}")
    print(f"  {C}  The PLC never sees the attack. Cost: ~30ns per packet.{N}")

def scenario_register_out_of_range(target, port):
    print(f"\n{B}═══ Scenario 4: Out-of-Range Register Access ═══{N}")
    print(f"  Source: authorized HMI → {target}:{port}")
    print(f"  Attack: Read registers 500-509 on unit 1 (allowed: 0-99)")
    print(f"  Expected: {R}DENIED (register range violation){N}")
    print()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5)
    try:
        sock.connect((target, port))
        send_frame(sock, build_read_holding(30, 1, 500, 10),
                   "Read regs 500-509 unit 1 (OUT OF RANGE)")
    except ConnectionRefusedError:
        print(f"  {R}✗ Connection refused{N}")
    except (ConnectionResetError, BrokenPipeError):
        print(f"  {R}✗ Connection killed — range violation{N}")
    finally:
        sock.close()

def main():
    parser = argparse.ArgumentParser(description="Aegis Modbus Traffic Simulator")
    parser.add_argument("--target", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=10502)
    parser.add_argument("--scenario", default="all",
                        choices=["all", "reads", "write", "banned", "outofrange"])
    args = parser.parse_args()

    print(f"{C}╔══════════════════════════════════════════════════════╗{N}")
    print(f"{C}║  Aegis Forge — Modbus DPI Test Simulator            ║{N}")
    print(f"{C}║  Target: {args.target}:{args.port}                            ║{N}")
    print(f"{C}╚══════════════════════════════════════════════════════╝{N}")

    scenarios = {
        "reads":      scenario_legitimate_reads,
        "write":      scenario_unauthorized_write,
        "banned":     scenario_banned_retry,
        "outofrange": scenario_register_out_of_range,
    }

    if args.scenario == "all":
        for name, fn in scenarios.items():
            fn(args.target, args.port)
            time.sleep(0.5)
    else:
        scenarios[args.scenario](args.target, args.port)

    print(f"\n{B}═══ Test Complete ═══{N}")
    print(f"  Check DPI proxy terminal for enforcement details.")
    print(f"  Ledger: cat aegis_ledger.jsonl | python3 -m json.tool")

if __name__ == "__main__":
    main()
