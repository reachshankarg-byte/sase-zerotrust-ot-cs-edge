#!/usr/bin/env python3
"""
Aegis Forge — EtherNet/IP CIP PLC Simulator (Allen-Bradley style)

Simulates a Rockwell CompactLogix/ControlLogix PLC responding to
EtherNet/IP CIP requests. These are the PLCs in automotive and
discrete manufacturing plants (Hyundai, Caterpillar, Ashok Leyland).

Simulated tags:
    Motor1_Speed    (DINT) — motor RPM setpoint
    Motor1_Running  (BOOL) — motor status
    Conveyor_Speed  (DINT) — conveyor belt speed
    Temp_Zone1      (REAL) — process temperature
    Valve_Open      (BOOL) — valve position
    Emergency_Stop  (BOOL) — E-stop status

Usage:
    python3 sim_enip_server.py --port 44818
"""

import argparse
import socket
import struct
import threading
import random
import time
import sys

sys.path.insert(0, '.')
from enip_parser import parse_enip, CIP_SERVICES

G = '\033[92m'; R = '\033[91m'; Y = '\033[93m'; C = '\033[96m'
B = '\033[1m'; D = '\033[2m'; N = '\033[0m'

# ─── Simulated PLC Tag Database ──────────────────────────────────────
# tag_name → (data_type, value)
# Data types: 0xC4=DINT, 0xC1=BOOL, 0xCA=REAL, 0xC3=INT

PLC_TAGS = {
    "Motor1_Speed":    [0x00C4, 1750],   # DINT, RPM
    "Motor1_Running":  [0x00C1, 1],      # BOOL
    "Conveyor_Speed":  [0x00C4, 850],    # DINT
    "Temp_Zone1":      [0x00CA, 72.5],   # REAL
    "Valve_Open":      [0x00C1, 0],      # BOOL
    "Emergency_Stop":  [0x00C1, 0],      # BOOL
    "Production_Count":[0x00C4, 14523],  # DINT
    "Line_Status":     [0x00C4, 1],      # DINT (1=running)
}

# Session handles issued to clients
active_sessions = {}
session_counter = [0x01000000]


def build_register_session_reply(session_handle, sender_context):
    """Build RegisterSession response."""
    data = struct.pack('<HH', 1, 0)  # protocol version, options
    header = struct.pack('<HHII', 0x0065, len(data), session_handle, 0)
    header += sender_context + struct.pack('<I', 0)
    return header + data


def build_cip_response(session_handle, sender_context, service, status, response_data=b''):
    """Wrap a CIP response in SendRRData."""
    # CIP response: service|0x80 + reserved + status + ext_status_size + data
    cip_msg = bytes([service | 0x80, 0x00, status, 0x00]) + response_data

    # CPF
    cpf = struct.pack('<H', 2)
    cpf += struct.pack('<HH', 0x0000, 0)              # null address item
    cpf += struct.pack('<HH', 0x00B2, len(cip_msg))   # unconnected data item
    cpf += cip_msg

    rr_data = struct.pack('<IH', 0, 0) + cpf

    header = struct.pack('<HHII', 0x006F, len(rr_data), session_handle, 0)
    header += sender_context + struct.pack('<I', 0)
    return header + rr_data


def build_read_tag_reply(session_handle, sender_context, data_type, value):
    """Build ReadTag response with typed value."""
    if data_type == 0x00C4:  # DINT
        val_data = struct.pack('<Hi', data_type, int(value))
    elif data_type == 0x00C1:  # BOOL
        val_data = struct.pack('<HB', data_type, 1 if value else 0)
    elif data_type == 0x00CA:  # REAL
        val_data = struct.pack('<Hf', data_type, float(value))
    elif data_type == 0x00C3:  # INT
        val_data = struct.pack('<Hh', data_type, int(value))
    else:
        val_data = struct.pack('<Hi', 0x00C4, int(value))

    return build_cip_response(session_handle, sender_context, 0x4C, 0x00, val_data)


def build_list_identity_reply(sender_context):
    """Build ListIdentity response identifying as CompactLogix."""
    identity = struct.pack('<H', 1)  # item count
    # Identity item
    product_name = b"1769-L33ER/A CompactLogix"
    item_data = struct.pack('<HH', 0x0001, 0)  # encap protocol version
    item_data += struct.pack('<HHIH', 0x0002, 0xAF12, 0, 0)  # socket addr (partial)
    item_data += struct.pack('<HHH', 0x0001, 0x000E, 0x0036)  # vendor, device type, product code
    item_data += struct.pack('<BBH', 20, 11, 0x0000)  # revision, status
    item_data += struct.pack('<I', 0x12345678)  # serial number
    item_data += struct.pack('<B', len(product_name)) + product_name
    item_data += struct.pack('<B', 0x03)  # state

    item = struct.pack('<HH', 0x000C, len(item_data)) + item_data
    data = identity + item

    header = struct.pack('<HHII', 0x0063, len(data), 0, 0)
    header += sender_context + struct.pack('<I', 0)
    return header + data


def handle_client(conn, addr):
    """Handle an EtherNet/IP TCP connection."""
    src_ip = addr[0]
    print(f"  PLC: Connection from {src_ip}:{addr[1]}")
    conn.settimeout(60)
    session = 0

    try:
        while True:
            data = conn.recv(1024)
            if not data or len(data) < 24:
                break

            req = parse_enip(data, src_ip, addr[1])
            if not req:
                continue

            sender_context = data[12:20]
            ts = time.strftime("%H:%M:%S")

            # ── RegisterSession ──
            if req.enip_command == 0x0065:
                session_counter[0] += 1
                session = session_counter[0]
                active_sessions[session] = src_ip
                print(f"  [{ts}] {C}RegisterSession{N} → handle 0x{session:08X}")
                conn.send(build_register_session_reply(session, sender_context))

            # ── UnRegisterSession ──
            elif req.enip_command == 0x0066:
                print(f"  [{ts}] {D}UnRegisterSession{N}")
                break

            # ── ListIdentity ──
            elif req.enip_command == 0x0063:
                print(f"  [{ts}] {C}ListIdentity{N} → CompactLogix")
                conn.send(build_list_identity_reply(sender_context))

            # ── CIP requests (SendRRData) ──
            elif req.enip_command == 0x006F and req.has_cip:
                service_base = req.cip_service & 0x7F

                # ReadTag
                if service_base == 0x4C:
                    tag = req.tag_name
                    if tag in PLC_TAGS:
                        dtype, value = PLC_TAGS[tag]
                        # Add noise to analog values
                        if dtype == 0x00CA:
                            value = round(value + random.uniform(-1, 1), 1)
                        print(f"  [{ts}] {G}ReadTag{N} '{tag}' → {value}")
                        conn.send(build_read_tag_reply(req.session_handle, sender_context, dtype, value))
                    else:
                        print(f"  [{ts}] {Y}ReadTag{N} '{tag}' → not found")
                        conn.send(build_cip_response(req.session_handle, sender_context, 0x4C, 0x04))

                # WriteTag
                elif service_base == 0x4D:
                    tag = req.tag_name
                    print(f"  [{ts}] {R}WriteTag{N} '{tag}' — {R}STATE MODIFIED{N}")
                    if tag in PLC_TAGS:
                        conn.send(build_cip_response(req.session_handle, sender_context, 0x4D, 0x00))
                    else:
                        conn.send(build_cip_response(req.session_handle, sender_context, 0x4D, 0x04))

                # Reset / Stop — critical
                elif service_base in (0x05, 0x07):
                    svc = CIP_SERVICES.get(service_base, "?")
                    print(f"  [{ts}] {R}██ {svc} ██{N} — {R}CRITICAL{N}")
                    conn.send(build_cip_response(req.session_handle, sender_context, service_base, 0x00))

                else:
                    svc = CIP_SERVICES.get(service_base, f"0x{service_base:02X}")
                    print(f"  [{ts}] {D}{svc}{N}")
                    conn.send(build_cip_response(req.session_handle, sender_context, service_base, 0x00))

    except (socket.timeout, ConnectionResetError, BrokenPipeError):
        pass
    finally:
        conn.close()
        print(f"  PLC: {src_ip} disconnected")


def main():
    parser = argparse.ArgumentParser(description="Aegis EtherNet/IP PLC Simulator")
    parser.add_argument("--port", type=int, default=44818)
    parser.add_argument("--bind", default="0.0.0.0")
    args = parser.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((args.bind, args.port))
    sock.listen(5)

    print(f"{C}╔══════════════════════════════════════════════════════╗{N}")
    print(f"{C}║  Aegis Forge — EtherNet/IP CIP PLC Simulator        ║{N}")
    print(f"{C}║  Allen-Bradley CompactLogix 1769-L33ER              ║{N}")
    print(f"{C}║  Listening on TCP {args.bind}:{args.port}                  ║{N}")
    print(f"{C}╠══════════════════════════════════════════════════════╣{N}")
    print(f"{C}║{N}  Tags: Motor1_Speed, Conveyor_Speed, Temp_Zone1     {C}║{N}")
    print(f"{C}║{N}        Valve_Open, Emergency_Stop, Line_Status      {C}║{N}")
    print(f"{C}╚══════════════════════════════════════════════════════╝{N}")
    print()

    try:
        while True:
            conn, addr = sock.accept()
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
    except KeyboardInterrupt:
        print("\n  PLC Simulator stopped.")
    finally:
        sock.close()


if __name__ == "__main__":
    main()
