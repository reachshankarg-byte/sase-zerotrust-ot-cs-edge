#!/usr/bin/env python3
"""
Aegis Forge — EtherNet/IP CIP Test Client

Simulates traffic against Allen-Bradley PLCs in a manufacturing plant.

Scenarios:
    reads    — Normal HMI/SCADA tag monitoring
    write    — Unauthorized tag write (change motor speed) — ATTACK
    critical — Reset/Stop services (halt production) — ATTACK
    discover — ListIdentity device enumeration
    all      — All scenarios in sequence

Usage:
    python3 sim_enip_client.py --target 127.0.0.1 --port 44819 --scenario all
"""

import argparse
import socket
import struct
import sys
import time

sys.path.insert(0, '.')
from enip_parser import (
    build_register_session, build_read_tag, build_write_tag,
    build_reset_service, build_stop_service, build_list_identity,
    parse_enip
)

G = '\033[92m'; R = '\033[91m'; Y = '\033[93m'; C = '\033[96m'
B = '\033[1m'; D = '\033[2m'; N = '\033[0m'


def register_session(sock):
    """Register an EtherNet/IP session (required before CIP)."""
    try:
        sock.send(build_register_session())
        resp = sock.recv(1024)
        if resp and len(resp) >= 8:
            session = struct.unpack('<I', resp[4:8])[0]
            return session
    except Exception:
        pass
    return 0


def send_cip(sock, frame, label):
    """Send a CIP request and interpret the response."""
    try:
        sock.send(frame)
        resp = sock.recv(1024)
        if not resp:
            print(f"  {R}✗{N} {label}: {R}Connection closed (DENIED){N}")
            return False
        req = parse_enip(resp)
        if req and req.has_cip:
            # Check CIP status (byte after service+reserved)
            print(f"  {G}✓{N} {label}: {G}OK{N}")
        else:
            print(f"  {G}✓{N} {label}: {G}Response{N} ({len(resp)} bytes)")
        return True
    except ConnectionResetError:
        print(f"  {R}✗{N} {label}: {R}Connection RESET (DENIED + BANNED){N}")
        return False
    except (BrokenPipeError, OSError):
        print(f"  {R}✗{N} {label}: {R}Blocked (IP BANNED){N}")
        return False
    except socket.timeout:
        print(f"  {R}✗{N} {label}: {Y}Timeout{N}")
        return False


def scenario_reads(target, port):
    print(f"\n{B}═══ Scenario 1: Legitimate Tag Monitoring ═══{N}")
    print(f"  Normal HMI/SCADA reads from CompactLogix")
    print(f"  Expected: {G}ALL ALLOWED{N}")
    print()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5)
    try:
        sock.connect((target, port))
        session = register_session(sock)
        if session:
            print(f"  {D}Session registered: 0x{session:08X}{N}")

        send_cip(sock, build_read_tag("Motor1_Speed"), "Read tag 'Motor1_Speed'")
        time.sleep(0.15)
        send_cip(sock, build_read_tag("Conveyor_Speed"), "Read tag 'Conveyor_Speed'")
        time.sleep(0.15)
        send_cip(sock, build_read_tag("Temp_Zone1"), "Read tag 'Temp_Zone1'")
        time.sleep(0.15)
        send_cip(sock, build_read_tag("Line_Status"), "Read tag 'Line_Status'")
    except ConnectionRefusedError:
        print(f"  {R}✗ Connection refused (is the DPI proxy running?){N}")
    finally:
        sock.close()


def scenario_write(target, port):
    print(f"\n{B}═══ Scenario 2: Unauthorized Tag Write ═══{N}")
    print(f"  Attack: WriteTag to change motor speed setpoint")
    print(f"  Impact: Motor overspeed → mechanical damage / safety hazard")
    print(f"  Expected: {R}DENIED + IP BANNED{N}")
    print()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5)
    try:
        sock.connect((target, port))
        register_session(sock)
        send_cip(sock, build_write_tag("Motor1_Speed", 9999),
                 "Write 'Motor1_Speed' = 9999 RPM (ATTACK)")
        time.sleep(0.2)
        send_cip(sock, build_write_tag("Valve_Open", 1),
                 "Write 'Valve_Open' = 1 (ATTACK)")
    except ConnectionRefusedError:
        print(f"  {R}✗ Connection refused{N}")
    except (ConnectionResetError, BrokenPipeError):
        print(f"  {R}✗ Connection killed by proxy (DENIED){N}")
    finally:
        sock.close()


def scenario_critical(target, port):
    print(f"\n{B}═══ Scenario 3: Critical Device Control ═══{N}")
    print(f"  Attack: Reset device + Stop motor via CIP services")
    print(f"  Impact: Halt production line, reset controller")
    print(f"  Expected: {R}DENIED + IP BANNED{N}")
    print()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5)
    try:
        sock.connect((target, port))
        register_session(sock)
        send_cip(sock, build_stop_service(),
                 "Stop service → Control Supervisor (CRITICAL)")
        time.sleep(0.2)
        send_cip(sock, build_reset_service(),
                 "Reset service → Identity object (CRITICAL)")
    except ConnectionRefusedError:
        print(f"  {R}✗ Connection refused{N}")
    except (ConnectionResetError, BrokenPipeError):
        print(f"  {R}✗ Connection killed (DENIED){N}")
    finally:
        sock.close()


def scenario_discover(target, port):
    print(f"\n{B}═══ Scenario 4: Device Discovery ═══{N}")
    print(f"  ListIdentity — enumerate EtherNet/IP devices")
    print(f"  Expected: {G}ALLOWED{N} (read-only discovery)")
    print()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5)
    try:
        sock.connect((target, port))
        send_cip(sock, build_list_identity(), "ListIdentity (discovery)")
    except ConnectionRefusedError:
        print(f"  {R}✗ Connection refused{N}")
    except (ConnectionResetError, BrokenPipeError):
        print(f"  {R}✗ Blocked (banned from earlier scenario){N}")
    finally:
        sock.close()


def main():
    parser = argparse.ArgumentParser(description="Aegis EtherNet/IP Test Client")
    parser.add_argument("--target", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=44819)
    parser.add_argument("--scenario", default="all",
                        choices=["all", "reads", "write", "critical", "discover"])
    args = parser.parse_args()

    print(f"{C}╔══════════════════════════════════════════════════════╗{N}")
    print(f"{C}║  Aegis Forge — EtherNet/IP CIP Test Client          ║{N}")
    print(f"{C}║  Target: {args.target}:{args.port}  (Allen-Bradley PLC)     ║{N}")
    print(f"{C}╚══════════════════════════════════════════════════════╝{N}")

    scenarios = {
        "reads":    scenario_reads,
        "write":    scenario_write,
        "critical": scenario_critical,
        "discover": scenario_discover,
    }

    if args.scenario == "all":
        for name, fn in scenarios.items():
            fn(args.target, args.port)
            time.sleep(0.5)
    else:
        scenarios[args.scenario](args.target, args.port)

    print(f"\n{B}═══ Test Complete ═══{N}")
    print(f"  Check DPI proxy for enforcement details.")


if __name__ == "__main__":
    main()
