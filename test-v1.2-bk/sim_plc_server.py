#!/usr/bin/env python3
"""
Aegis Forge — Modbus TCP PLC Simulator (Slave)

Simulates 3 OT devices (units 1-3) responding to Modbus TCP requests.
This is the "PLC" that sits on the OT side of the edge device.

Unit 1: Temperature Controller — Holding registers 0-99
Unit 2: Pressure Sensor        — Holding registers 0-49
Unit 3: Motor Drive (VFD)      — Holding registers 0-199

Usage:
    python3 sim_plc_server.py --port 1502

This listens on port 1502 (the "real PLC" port).
The DPI proxy listens on 10502 and forwards inspected traffic here.
"""

import argparse
import socket
import struct
import threading
import time
import sys
import random

# ─── Simulated PLC Register State ─────────────────────────────────────
# Each unit has a dict of register_address → value (uint16)

plc_registers = {
    1: {},  # Temperature controller
    2: {},  # Pressure sensor
    3: {},  # Motor drive
}

def init_plc_state():
    """Initialize realistic PLC register values."""
    # Unit 1: Temperature controller
    for i in range(100):
        if i < 10:
            plc_registers[1][i] = random.randint(200, 350)    # temps in 0.1°C (20.0-35.0°C)
        elif i < 20:
            plc_registers[1][i] = random.randint(0, 100)      # % outputs
        elif i < 40:
            plc_registers[1][i] = random.randint(0, 1)        # status bits
        else:
            plc_registers[1][i] = random.randint(250, 300)    # setpoints

    # Unit 2: Pressure sensor
    for i in range(50):
        if i < 10:
            plc_registers[2][i] = random.randint(1000, 1500)  # pressure in mbar
        elif i < 20:
            plc_registers[2][i] = random.randint(0, 65535)    # raw ADC values
        else:
            plc_registers[2][i] = 0                            # reserved

    # Unit 3: Motor drive (VFD)
    for i in range(200):
        if i < 10:
            plc_registers[3][i] = random.randint(0, 3000)     # speed RPM
        elif i < 20:
            plc_registers[3][i] = random.randint(0, 100)      # current %
        elif i < 50:
            plc_registers[3][i] = random.randint(0, 1)        # status
        elif 100 <= i < 120:
            plc_registers[3][i] = random.randint(0, 3000)     # speed setpoints
        else:
            plc_registers[3][i] = 0


def build_response_read(trans_id, unit_id, values):
    """Build Modbus TCP response for read holding registers."""
    byte_count = len(values) * 2
    pdu = struct.pack('BB', 0x03, byte_count)
    for v in values:
        pdu += struct.pack('>H', v)
    length = len(pdu) + 1  # +1 for unit_id
    mbap = struct.pack('>HHHB', trans_id, 0x0000, length, unit_id)
    return mbap + pdu


def build_response_write_single(trans_id, unit_id, address, value):
    """Build Modbus TCP response for write single register (echo)."""
    pdu = struct.pack('>BHH', 0x06, address, value)
    length = len(pdu) + 1
    mbap = struct.pack('>HHHB', trans_id, 0x0000, length, unit_id)
    return mbap + pdu


def build_response_write_multiple(trans_id, unit_id, address, quantity):
    """Build Modbus TCP response for write multiple registers."""
    pdu = struct.pack('>BHH', 0x10, address, quantity)
    length = len(pdu) + 1
    mbap = struct.pack('>HHHB', trans_id, 0x0000, length, unit_id)
    return mbap + pdu


def build_exception(trans_id, unit_id, func_code, exception_code):
    """Build Modbus exception response."""
    pdu = struct.pack('BB', func_code | 0x80, exception_code)
    length = len(pdu) + 1
    mbap = struct.pack('>HHHB', trans_id, 0x0000, length, unit_id)
    return mbap + pdu


def handle_request(data, addr):
    """Process a Modbus TCP request and return response bytes."""
    if len(data) < 8:
        return None

    trans_id = struct.unpack('>H', data[0:2])[0]
    proto_id = struct.unpack('>H', data[2:4])[0]
    length   = struct.unpack('>H', data[4:6])[0]
    unit_id  = data[6]
    func_code = data[7]

    if proto_id != 0x0000:
        return None  # Not Modbus TCP

    if unit_id not in plc_registers:
        # Exception: Gateway Target Device Failed to Respond
        return build_exception(trans_id, unit_id, func_code, 0x0B)

    regs = plc_registers[unit_id]

    # ── Read Holding Registers (FC 0x03) ──
    if func_code == 0x03 and len(data) >= 12:
        start_addr = struct.unpack('>H', data[8:10])[0]
        quantity   = struct.unpack('>H', data[10:12])[0]

        if quantity < 1 or quantity > 125:
            return build_exception(trans_id, unit_id, func_code, 0x03)

        values = []
        for i in range(quantity):
            addr_i = start_addr + i
            values.append(regs.get(addr_i, 0))

        ts = time.strftime("%H:%M:%S")
        print(f"  [{ts}] Unit {unit_id} | READ  regs {start_addr}-{start_addr+quantity-1} "
              f"→ {values[:5]}{'...' if len(values)>5 else ''}")
        return build_response_read(trans_id, unit_id, values)

    # ── Read Input Registers (FC 0x04) ──
    elif func_code == 0x04 and len(data) >= 12:
        start_addr = struct.unpack('>H', data[8:10])[0]
        quantity   = struct.unpack('>H', data[10:12])[0]
        values = [regs.get(start_addr + i, 0) for i in range(quantity)]
        ts = time.strftime("%H:%M:%S")
        print(f"  [{ts}] Unit {unit_id} | READ  input regs {start_addr}-{start_addr+quantity-1}")
        return build_response_read(trans_id, unit_id, values)

    # ── Write Single Register (FC 0x06) ──
    elif func_code == 0x06 and len(data) >= 12:
        address = struct.unpack('>H', data[8:10])[0]
        value   = struct.unpack('>H', data[10:12])[0]
        regs[address] = value
        ts = time.strftime("%H:%M:%S")
        print(f"  [{ts}] Unit {unit_id} | WRITE reg {address} = {value}")
        return build_response_write_single(trans_id, unit_id, address, value)

    # ── Write Multiple Registers (FC 0x10) ──
    elif func_code == 0x10 and len(data) >= 13:
        start_addr = struct.unpack('>H', data[8:10])[0]
        quantity   = struct.unpack('>H', data[10:12])[0]
        byte_count = data[12]

        if len(data) >= 13 + byte_count:
            for i in range(quantity):
                val = struct.unpack('>H', data[13 + i*2 : 15 + i*2])[0]
                regs[start_addr + i] = val

        ts = time.strftime("%H:%M:%S")
        print(f"  [{ts}] Unit {unit_id} | WRITE regs {start_addr}-{start_addr+quantity-1} "
              f"({quantity} registers)")
        return build_response_write_multiple(trans_id, unit_id, start_addr, quantity)

    # ── Diagnostics (FC 0x08) ──
    elif func_code == 0x08:
        ts = time.strftime("%H:%M:%S")
        print(f"  [{ts}] Unit {unit_id} | DIAGNOSTICS (echo back)")
        return data  # Echo

    else:
        # Exception: Illegal Function
        return build_exception(trans_id, unit_id, func_code, 0x01)


def handle_client(conn, addr):
    """Handle a single Modbus TCP client connection."""
    print(f"  PLC: Client connected from {addr[0]}:{addr[1]}")
    conn.settimeout(60)
    try:
        while True:
            data = conn.recv(512)
            if not data:
                break
            response = handle_request(data, addr)
            if response:
                conn.send(response)
    except (socket.timeout, ConnectionResetError, BrokenPipeError):
        pass
    finally:
        conn.close()
        print(f"  PLC: Client {addr[0]}:{addr[1]} disconnected")


def main():
    parser = argparse.ArgumentParser(description="Aegis Modbus PLC Simulator")
    parser.add_argument("--port", type=int, default=1502, help="Listen port (default: 1502)")
    parser.add_argument("--bind", default="0.0.0.0", help="Bind address")
    args = parser.parse_args()

    init_plc_state()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((args.bind, args.port))
    sock.listen(5)

    print("╔══════════════════════════════════════════════════════╗")
    print("║  Aegis Forge — Modbus PLC Simulator                 ║")
    print(f"║  Listening on {args.bind}:{args.port}                        ║")
    print("║  Units: 1=TempCtrl, 2=Pressure, 3=MotorVFD         ║")
    print("╚══════════════════════════════════════════════════════╝")
    print("")

    try:
        while True:
            conn, addr = sock.accept()
            t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
            t.start()
    except KeyboardInterrupt:
        print("\n  PLC Simulator stopped.")
    finally:
        sock.close()


if __name__ == "__main__":
    main()
