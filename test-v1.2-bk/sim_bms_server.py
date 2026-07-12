#!/usr/bin/env python3
"""
Aegis Forge — BACnet/IP BMS Simulator

Simulates data center BMS devices responding to BACnet/IP requests.
These are the exact devices found in banking data centers:

    Device 1001: HVAC Chiller Controller (Trane/JCI)
    Device 1002: UPS Monitor (Vertiv Liebert)
    Device 1003: Access Control Panel (Honeywell)
    Device 1004: Fire Suppression Controller

Usage:
    python3 sim_bms_server.py --port 47808
"""

import argparse
import socket
import struct
import threading
import random
import time
import sys

sys.path.insert(0, '.')
from bacnet_parser import (
    parse_bacnet_ip, build_i_am, OBJECT_TYPES,
    PDUType, CONFIRMED_SERVICES
)

G = '\033[92m'; R = '\033[91m'; Y = '\033[93m'; C = '\033[96m'
B = '\033[1m'; D = '\033[2m'; N = '\033[0m'

# ─── Simulated BMS Device State ──────────────────────────────────────
# Object type → instance → property_id → value

BMS_STATE = {
    # Device 1001: HVAC Chiller
    "chiller": {
        (0, 1): {"name": "Supply-Temp", 85: 72.5, 36: "Supply Air Temperature"},
        (0, 2): {"name": "Return-Temp", 85: 75.2, 36: "Return Air Temperature"},
        (0, 3): {"name": "Chiller-Load", 85: 68.0, 36: "Chiller Load %"},
        (1, 1): {"name": "Cooling-Setpoint", 85: 72.0, 36: "Cooling Setpoint"},
        (1, 2): {"name": "Fan-Speed", 85: 85.0, 36: "Fan Speed %"},
        (4, 1): {"name": "Chiller-Status", 85: 1, 36: "Chiller Running"},
        (4, 2): {"name": "Alarm-Active", 85: 0, 36: "Alarm Status"},
    },
    # Device 1002: UPS Monitor
    "ups": {
        (0, 10): {"name": "Battery-Voltage", 85: 54.2, 36: "Battery Voltage"},
        (0, 11): {"name": "Load-Percent", 85: 42.0, 36: "UPS Load %"},
        (0, 12): {"name": "Runtime-Minutes", 85: 28.0, 36: "Runtime Remaining"},
        (0, 13): {"name": "Input-Voltage", 85: 230.5, 36: "Input Voltage"},
        (4, 10): {"name": "On-Battery", 85: 0, 36: "On Battery Power"},
        (4, 11): {"name": "Bypass-Active", 85: 0, 36: "Bypass Mode"},
        (1, 10): {"name": "Output-Voltage-Set", 85: 230.0, 36: "Output Voltage Setpoint"},
    },
    # Device 1003: Access Control
    "access": {
        (4, 20): {"name": "Door-ServerRoom", 85: 0, 36: "Server Room Door"},
        (4, 21): {"name": "Door-MDF", 85: 0, 36: "MDF Room Door"},
        (4, 22): {"name": "Door-Emergency", 85: 0, 36: "Emergency Exit"},
        (3, 20): {"name": "Badge-Last", 85: 1, 36: "Last Badge Read"},
        (0, 20): {"name": "Temp-ServerRoom", 85: 71.8, 36: "Server Room Temp"},
    },
    # Device 1004: Fire Suppression
    "fire": {
        (4, 30): {"name": "Suppression-Armed", 85: 1, 36: "System Armed"},
        (4, 31): {"name": "Smoke-Detected", 85: 0, 36: "Smoke Detector"},
        (4, 32): {"name": "Discharge-Active", 85: 0, 36: "Agent Discharge"},
        (0, 30): {"name": "Agent-Level", 85: 98.5, 36: "Agent Level %"},
    },
}


def build_read_ack(invoke_id, service_choice, object_type, instance, property_id, value):
    """Build a Complex-ACK response for ReadProperty."""
    obj_id = ((object_type & 0x3FF) << 22) | (instance & 0x3FFFFF)

    # Build property value
    if isinstance(value, float):
        val_bytes = bytes([0x44]) + struct.pack('>f', value)
    elif isinstance(value, int):
        if value <= 255:
            val_bytes = bytes([0x21, value & 0xFF])
        else:
            val_bytes = bytes([0x22]) + struct.pack('>H', value)
    elif isinstance(value, str):
        encoded = value.encode('utf-8')
        val_bytes = bytes([0x75, 0x00, len(encoded)]) + encoded
    else:
        val_bytes = bytes([0x21, 0x00])

    # APDU: Complex-ACK
    apdu = bytes([
        0x30,               # PDU type 3 = Complex-ACK
        invoke_id,
        service_choice,     # 12 = ReadProperty
        0x0C,               # Context tag 0: objectIdentifier
    ]) + struct.pack('>I', obj_id) + bytes([
        0x19, property_id,  # Context tag 1: propertyIdentifier
        0x3E,               # Opening tag 3: propertyValue
    ]) + val_bytes + bytes([0x3F])  # Closing tag 3

    # NPDU
    npdu = bytes([0x01, 0x00])

    # BVLC
    total_len = 4 + len(npdu) + len(apdu)
    bvlc = bytes([0x81, 0x0A]) + struct.pack('>H', total_len)

    return bvlc + npdu + apdu


def build_simple_ack(invoke_id, service_choice):
    """Build Simple-ACK response."""
    apdu = bytes([0x20, invoke_id, service_choice])
    npdu = bytes([0x01, 0x00])
    total_len = 4 + len(npdu) + len(apdu)
    bvlc = bytes([0x81, 0x0A]) + struct.pack('>H', total_len)
    return bvlc + npdu + apdu


def build_error_response(invoke_id, service_choice, error_class=2, error_code=31):
    """Build Error response (e.g., unknown-property)."""
    apdu = bytes([0x50, invoke_id, service_choice, 0x91, error_class, 0x91, error_code])
    npdu = bytes([0x01, 0x00])
    total_len = 4 + len(npdu) + len(apdu)
    bvlc = bytes([0x81, 0x0A]) + struct.pack('>H', total_len)
    return bvlc + npdu + apdu


def handle_request(data, addr, sock):
    """Process BACnet/IP request and send response."""
    req = parse_bacnet_ip(data, addr[0], addr[1])
    if not req:
        return

    ts = time.strftime("%H:%M:%S")

    if req.pdu_type == PDUType.UNCONFIRMED_REQUEST:
        if req.service_choice == 8:  # WhoIs
            print(f"  [{ts}] {C}WhoIs{N} from {addr[0]}:{addr[1]} → sending IAm")
            for dev_id in [1001, 1002, 1003, 1004]:
                response = build_i_am(dev_id)
                sock.sendto(response, addr)
        else:
            print(f"  [{ts}] {D}{req.service_name} from {addr[0]}:{addr[1]}{N}")
        return

    if req.pdu_type == PDUType.CONFIRMED_REQUEST:
        # ReadProperty
        if req.service_choice == 12 and req.object_type is not None:
            obj_key = (req.object_type, req.object_instance)
            prop_id = req.property_id if req.property_id else 85

            # Search all devices for this object
            found = False
            for dev_name, objects in BMS_STATE.items():
                if obj_key in objects:
                    props = objects[obj_key]
                    name = props.get("name", "?")
                    if prop_id in props:
                        value = props[prop_id]
                        # Add some noise to analog values
                        if isinstance(value, float):
                            value = round(value + random.uniform(-0.5, 0.5), 1)

                        obj_type_name = OBJECT_TYPES.get(req.object_type, "?")
                        print(f"  [{ts}] {G}READ{N}  {obj_type_name}:{req.object_instance} "
                              f"({name}) prop={prop_id} → {value}")

                        response = build_read_ack(req.invoke_id, 12,
                                                   req.object_type, req.object_instance,
                                                   prop_id, value)
                        sock.sendto(response, addr)
                        found = True
                        break

            if not found:
                print(f"  [{ts}] {Y}READ{N}  Unknown object {req.object_type}:{req.object_instance}")
                response = build_error_response(req.invoke_id, 12, 2, 31)
                sock.sendto(response, addr)

        # WriteProperty
        elif req.service_choice == 15 and req.object_type is not None:
            obj_key = (req.object_type, req.object_instance)
            obj_type_name = OBJECT_TYPES.get(req.object_type, "?")
            print(f"  [{ts}] {R}WRITE{N} {obj_type_name}:{req.object_instance} "
                  f"prop={req.property_id} — {R}STATE MODIFIED{N}")

            response = build_simple_ack(req.invoke_id, 15)
            sock.sendto(response, addr)

        # ReinitializeDevice
        elif req.service_choice == 20:
            print(f"  [{ts}] {R}██ REINITIALIZE DEVICE ██{N} — {R}CRITICAL OPERATION{N}")
            response = build_simple_ack(req.invoke_id, 20)
            sock.sendto(response, addr)

        # DeviceCommunicationControl
        elif req.service_choice == 17:
            print(f"  [{ts}] {R}██ DEVICE COMM CONTROL ██{N} — {R}CRITICAL OPERATION{N}")
            response = build_simple_ack(req.invoke_id, 17)
            sock.sendto(response, addr)

        else:
            svc_name = CONFIRMED_SERVICES.get(req.service_choice, f"Service_{req.service_choice}")
            print(f"  [{ts}] {D}{svc_name} (invoke={req.invoke_id}){N}")
            response = build_simple_ack(req.invoke_id, req.service_choice)
            sock.sendto(response, addr)


def main():
    parser = argparse.ArgumentParser(description="Aegis BACnet BMS Simulator")
    parser.add_argument("--port", type=int, default=47808)
    parser.add_argument("--bind", default="0.0.0.0")
    args = parser.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((args.bind, args.port))

    print(f"{C}╔══════════════════════════════════════════════════════╗{N}")
    print(f"{C}║  Aegis Forge — BACnet BMS Simulator                 ║{N}")
    print(f"{C}║  Listening on UDP {args.bind}:{args.port}                  ║{N}")
    print(f"{C}╠══════════════════════════════════════════════════════╣{N}")
    print(f"{C}║{N}  Device 1001: HVAC Chiller Controller               {C}║{N}")
    print(f"{C}║{N}  Device 1002: UPS Monitor (Vertiv)                  {C}║{N}")
    print(f"{C}║{N}  Device 1003: Access Control Panel                  {C}║{N}")
    print(f"{C}║{N}  Device 1004: Fire Suppression Controller           {C}║{N}")
    print(f"{C}╚══════════════════════════════════════════════════════╝{N}")
    print()

    try:
        while True:
            data, addr = sock.recvfrom(1500)
            handle_request(data, addr, sock)
    except KeyboardInterrupt:
        print(f"\n  BMS Simulator stopped.")
    finally:
        sock.close()


if __name__ == "__main__":
    main()
