#!/usr/bin/env python3
"""
Aegis Forge — BACnet/IP BMS Test Client

Simulates traffic against data center building management systems.
Tests both legitimate monitoring and attack scenarios.

Scenarios:
    reads    — Normal BMS monitoring (HVAC temps, UPS status)
    write    — Unauthorized write to chiller setpoint (ATTACK)
    critical — ReinitializeDevice + DeviceCommunicationControl (ATTACK)
    discover — WhoIs broadcast (discovery)
    all      — All scenarios in sequence

Usage:
    python3 sim_bms_client.py --target 127.0.0.1 --port 47808 --scenario all
"""

import argparse
import socket
import struct
import sys
import time

sys.path.insert(0, '.')
from bacnet_parser import (
    build_read_property, build_write_property, build_who_is,
    build_reinitialize_device, build_device_comm_control,
    parse_bacnet_ip, OBJECT_TYPES, PDUType
)

G = '\033[92m'; R = '\033[91m'; Y = '\033[93m'; C = '\033[96m'
B = '\033[1m'; D = '\033[2m'; N = '\033[0m'

def send_bacnet(sock, frame, target, port, label, expect_response=True):
    """Send a BACnet/IP frame and wait for response."""
    try:
        sock.sendto(frame, (target, port))
        if expect_response:
            sock.settimeout(3)
            data, addr = sock.recvfrom(1500)
            req = parse_bacnet_ip(data)
            if req:
                if req.pdu_type == PDUType.ERROR:
                    print(f"  {Y}△{N} {label}: {Y}Error response{N}")
                elif "ACK" in req.service_name:
                    print(f"  {G}✓{N} {label}: {G}OK{N} ({req.service_name})")
                else:
                    print(f"  {G}✓{N} {label}: {G}Response{N} ({req.service_name})")
            else:
                print(f"  {G}✓{N} {label}: {G}Response{N} ({len(data)} bytes)")
            return True
        return True
    except socket.timeout:
        print(f"  {R}✗{N} {label}: {R}No response (dropped by DPI){N}")
        return False
    except OSError as e:
        print(f"  {R}✗{N} {label}: {R}{e}{N}")
        return False


def scenario_reads(target, port):
    """Normal BMS monitoring — read HVAC and UPS values."""
    print(f"\n{B}═══ Scenario 1: Legitimate BMS Monitoring ═══{N}")
    print(f"  Normal data center monitoring reads")
    print(f"  Expected: {G}ALL ALLOWED{N}")
    print()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # Read HVAC supply temperature (AnalogInput:1, PresentValue=85)
        send_bacnet(sock, build_read_property(1, 0, 1, 85), target, port,
                    "Read HVAC Supply Temp (AnalogInput:1)")
        time.sleep(0.2)

        # Read HVAC return temperature
        send_bacnet(sock, build_read_property(2, 0, 2, 85), target, port,
                    "Read HVAC Return Temp (AnalogInput:2)")
        time.sleep(0.2)

        # Read UPS battery voltage (AnalogInput:10)
        send_bacnet(sock, build_read_property(3, 0, 10, 85), target, port,
                    "Read UPS Battery Voltage (AnalogInput:10)")
        time.sleep(0.2)

        # Read UPS load percentage
        send_bacnet(sock, build_read_property(4, 0, 11, 85), target, port,
                    "Read UPS Load % (AnalogInput:11)")
        time.sleep(0.2)

        # Read server room door status (BinaryInput:20)
        send_bacnet(sock, build_read_property(5, 3, 20, 85), target, port,
                    "Read Server Room Door (BinaryInput:20)")
    finally:
        sock.close()


def scenario_write(target, port):
    """Unauthorized write to chiller setpoint — ATTACK."""
    print(f"\n{B}═══ Scenario 2: Unauthorized Write to Chiller ═══{N}")
    print(f"  Attack: WriteProperty to cooling setpoint")
    print(f"  Impact: Thermal shutdown → server damage → millions in losses")
    print(f"  Reference: Equinix Singapore cooling failure (banking outage)")
    print(f"  Expected: {R}DENIED + IP BANNED{N}")
    print()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # Write to cooling setpoint (AnalogOutput:1, PresentValue)
        # Setting to 95°F would cause thermal shutdown
        send_bacnet(sock, build_write_property(10, 1, 1, 85), target, port,
                    "Write Cooling Setpoint = 95°F (ATTACK)")
        time.sleep(0.3)

        # Try to write UPS output voltage
        send_bacnet(sock, build_write_property(11, 1, 10, 85), target, port,
                    "Write UPS Output Voltage (ATTACK)")
    finally:
        sock.close()


def scenario_critical(target, port):
    """Critical device control operations — ATTACK."""
    print(f"\n{B}═══ Scenario 3: Critical Device Control ═══{N}")
    print(f"  Attack: ReinitializeDevice + DeviceCommunicationControl")
    print(f"  Impact: Reboot HVAC controller → cooling loss")
    print(f"  Reference: Claroty CVSS 9.8 Vertiv UPS vulnerability")
    print(f"  Expected: {R}DENIED + IP BANNED{N}")
    print()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # ReinitializeDevice — reboot the HVAC controller
        send_bacnet(sock, build_reinitialize_device(20, 1), target, port,
                    "ReinitializeDevice — REBOOT HVAC (CRITICAL)")
        time.sleep(0.3)

        # DeviceCommunicationControl — disable device communications
        send_bacnet(sock, build_device_comm_control(21, 0, 2), target, port,
                    "DeviceCommControl — DISABLE DEVICE (CRITICAL)")
    finally:
        sock.close()


def scenario_discover(target, port):
    """WhoIs discovery broadcast — safe."""
    print(f"\n{B}═══ Scenario 4: BACnet Discovery ═══{N}")
    print(f"  WhoIs broadcast — device enumeration")
    print(f"  Expected: {G}ALLOWED{N} (read-only discovery)")
    print()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        send_bacnet(sock, build_who_is(), target, port,
                    "WhoIs broadcast (discovery)", expect_response=True)
    finally:
        sock.close()


def main():
    parser = argparse.ArgumentParser(description="Aegis BACnet BMS Test Client")
    parser.add_argument("--target", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=47808)
    parser.add_argument("--scenario", default="all",
                        choices=["all", "reads", "write", "critical", "discover"])
    args = parser.parse_args()

    print(f"{C}╔══════════════════════════════════════════════════════╗{N}")
    print(f"{C}║  Aegis Forge — BACnet BMS Test Client               ║{N}")
    print(f"{C}║  Target: {args.target}:{args.port}  (Data Center BMS)       ║{N}")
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
    print(f"  Ledger: cat aegis_ledger.jsonl | python3 -m json.tool")


if __name__ == "__main__":
    main()
