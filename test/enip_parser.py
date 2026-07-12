#!/usr/bin/env python3
"""
Aegis Forge — EtherNet/IP CIP Protocol Parser

Parses EtherNet/IP (ENIP) encapsulation and CIP (Common Industrial Protocol)
messages. This is the dominant protocol for Allen-Bradley / Rockwell PLCs
(CompactLogix, ControlLogix) found in automotive and discrete manufacturing.

Frame structure:
    [ENIP Encapsulation Header (24 bytes)] [CPF / Command Data] [CIP Message]

    ENIP Header:
        Command(2) | Length(2) | SessionHandle(4) | Status(4)
        SenderContext(8) | Options(4)

    Common commands:
        0x0065 RegisterSession
        0x0066 UnRegisterSession
        0x006F SendRRData (unconnected — most CIP requests)
        0x0070 SendUnitData (connected/implicit messaging)
        0x0063 ListIdentity (discovery)

    CIP Message (inside SendRRData):
        Service(1) | RequestPathSize(1) | RequestPath(n) | RequestData(n)

Manufacturing relevance:
    - Allen-Bradley CompactLogix / ControlLogix (automotive plants)
    - Service 0x4C = Read Tag, 0x4D = Write Tag, 0x4E = Read Modify Write
    - Unauthorized tag writes can change motor speeds, valve states, setpoints
    - Class 0x69 (Symbol Object) exposes named tags for manipulation
"""

import struct
from datetime import datetime
from enum import IntEnum

# ─── ENIP Commands ───────────────────────────────────────────────────
ENIP_COMMANDS = {
    0x0004: "ListServices",
    0x0063: "ListIdentity",
    0x0064: "ListInterfaces",
    0x0065: "RegisterSession",
    0x0066: "UnRegisterSession",
    0x006F: "SendRRData",       # Unconnected messaging (most CIP)
    0x0070: "SendUnitData",     # Connected messaging (implicit I/O)
    0x0072: "IndicateStatus",
    0x0073: "Cancel",
}

# ─── CIP Services ────────────────────────────────────────────────────
CIP_SERVICES = {
    0x01: "GetAttributesAll",
    0x02: "SetAttributesAll",
    0x03: "GetAttributeList",
    0x04: "SetAttributeList",
    0x05: "Reset",              # CRITICAL — resets device
    0x06: "Start",
    0x07: "Stop",               # CRITICAL — stops device
    0x08: "Create",
    0x09: "Delete",
    0x0A: "MultipleServicePacket",
    0x0D: "ApplyAttributes",
    0x0E: "GetAttributeSingle",
    0x10: "SetAttributeSingle",
    0x11: "FindNextObjectInstance",
    0x14: "Restore",
    0x15: "Save",
    0x16: "NOP",
    0x18: "GetMember",
    0x19: "SetMember",
    0x4B: "ExecutePCCC",        # Legacy PLC-5/SLC
    0x4C: "ReadTag",            # Read named tag
    0x4D: "WriteTag",           # Write named tag — DANGEROUS
    0x4E: "ReadModifyWriteTag", # DANGEROUS
    0x52: "ReadTagFragmented",
    0x53: "WriteTagFragmented", # DANGEROUS
    0x54: "GetInstanceAttributeList",
}

# Response bit — service | 0x80 = response
def is_response(service):
    return (service & 0x80) != 0

# ─── CIP Object Classes ──────────────────────────────────────────────
CIP_CLASSES = {
    0x01: "Identity",
    0x02: "MessageRouter",
    0x04: "Assembly",
    0x06: "ConnectionManager",
    0x28: "MotorData",
    0x29: "ControlSupervisor",  # Motor start/stop control
    0x2A: "ACDrive",            # Variable frequency drive
    0x69: "Symbol",             # Named tags
    0x6B: "Template",
    0x6C: "Program",
    0xAC: "ModbusBridge",
}

# ─── Risk Classification ─────────────────────────────────────────────
CIP_SAFE = {0x01, 0x03, 0x0E, 0x11, 0x16, 0x18, 0x4C, 0x52, 0x54}  # reads
CIP_WRITE = {0x02, 0x04, 0x10, 0x19, 0x4D, 0x4E, 0x53, 0x0D}       # writes
CIP_CRITICAL = {0x05, 0x07, 0x09, 0x14, 0x4B}                       # reset/stop/delete/pccc

def cip_service_risk(service):
    base = service & 0x7F  # strip response bit
    if base in CIP_SAFE:
        return "safe"
    elif base in CIP_WRITE:
        return "dangerous"
    elif base in CIP_CRITICAL:
        return "critical"
    return "unknown"

def cip_is_write(service):
    base = service & 0x7F
    return base in CIP_WRITE or base in CIP_CRITICAL


# ═══════════════════════════════════════════════════════════════════════
#  PARSED REQUEST
# ═══════════════════════════════════════════════════════════════════════

class ParsedENIPRequest:
    def __init__(self):
        self.timestamp = datetime.now()
        self.src_ip = ""
        self.src_port = 0
        self.dst_ip = ""
        self.dst_port = 44818

        # ENIP header
        self.enip_command = 0
        self.enip_length = 0
        self.session_handle = 0
        self.enip_status = 0
        self.command_name = ""

        # CIP message
        self.has_cip = False
        self.cip_service = 0
        self.cip_service_name = ""
        self.cip_class = None
        self.cip_class_name = ""
        self.cip_instance = None
        self.tag_name = ""

        # Classification
        self.risk = ""
        self.is_write = False

    def to_opa_input(self):
        return {
            "protocol": "enip",
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "enip_command": self.enip_command,
            "command_name": self.command_name,
            "session_handle": self.session_handle,
            "cip_service": self.cip_service,
            "cip_service_name": self.cip_service_name,
            "cip_class": self.cip_class,
            "cip_class_name": self.cip_class_name,
            "cip_instance": self.cip_instance,
            "tag_name": self.tag_name,
            "risk": self.risk,
            "is_write": self.is_write,
            "timestamp": int(self.timestamp.timestamp()),
            "hour_of_day": self.timestamp.hour,
            "day_of_week": self.timestamp.strftime("%A"),
        }


# ═══════════════════════════════════════════════════════════════════════
#  PARSER
# ═══════════════════════════════════════════════════════════════════════

def parse_enip(data, src_ip="", src_port=0, dst_ip="", dst_port=44818):
    """Parse an EtherNet/IP packet. Returns ParsedENIPRequest or None."""
    if len(data) < 24:
        return None

    req = ParsedENIPRequest()
    req.src_ip = src_ip
    req.src_port = src_port
    req.dst_ip = dst_ip
    req.dst_port = dst_port

    # ── ENIP Encapsulation Header (24 bytes) ──
    req.enip_command = struct.unpack('<H', data[0:2])[0]
    req.enip_length = struct.unpack('<H', data[2:4])[0]
    req.session_handle = struct.unpack('<I', data[4:8])[0]
    req.enip_status = struct.unpack('<I', data[8:12])[0]
    # SenderContext[8] = data[12:20], Options[4] = data[20:24]

    req.command_name = ENIP_COMMANDS.get(req.enip_command, f"ENIP_0x{req.enip_command:04X}")

    # Only SendRRData (0x6F) and SendUnitData (0x70) carry CIP messages
    if req.enip_command not in (0x006F, 0x0070):
        # Session management / discovery — lower risk
        if req.enip_command in (0x0063, 0x0004, 0x0064):
            req.risk = "discovery"
        elif req.enip_command in (0x0065, 0x0066):
            req.risk = "safe"  # session register/unregister
        else:
            req.risk = "safe"
        return req

    # ── Parse CIP from command data ──
    # Command data starts at byte 24
    # For SendRRData: InterfaceHandle(4) + Timeout(2) + CPF
    cip_offset = 24

    if req.enip_command == 0x006F:
        # SendRRData: skip interface handle (4) + timeout (2)
        cip_offset = 24 + 6

    # CPF (Common Packet Format): ItemCount(2) + items
    if len(data) < cip_offset + 2:
        return req

    item_count = struct.unpack('<H', data[cip_offset:cip_offset+2])[0]
    cpf_offset = cip_offset + 2

    # Walk CPF items to find the data item (type 0x00B2 = unconnected data)
    for _ in range(min(item_count, 4)):
        if len(data) < cpf_offset + 4:
            break
        item_type = struct.unpack('<H', data[cpf_offset:cpf_offset+2])[0]
        item_len = struct.unpack('<H', data[cpf_offset+2:cpf_offset+4])[0]
        item_data_offset = cpf_offset + 4

        # 0x00B2 = Unconnected Data Item, 0x00B1 = Connected Data Item
        if item_type in (0x00B2, 0x00B1) and item_len > 0:
            _parse_cip_message(data, item_data_offset, item_len, req)
            break

        cpf_offset = item_data_offset + item_len

    return req


def _parse_cip_message(data, offset, length, req):
    """Parse the CIP message inside the CPF data item."""
    if len(data) < offset + 2:
        return

    req.has_cip = True

    # For connected data, first 2 bytes are sequence count — skip if present
    # Detect: unconnected starts directly with service byte

    service = data[offset]

    # Heuristic: if this looks like a sequence count (connected messaging),
    # the actual service is 2 bytes later
    if req.enip_command == 0x0070:  # SendUnitData = connected
        offset += 2  # skip sequence count
        if len(data) < offset + 2:
            return
        service = data[offset]

    req.cip_service = service
    req.cip_service_name = CIP_SERVICES.get(service & 0x7F, f"Service_0x{service & 0x7F:02X}")
    if is_response(service):
        req.cip_service_name += "-Response"

    req.risk = cip_service_risk(service)
    req.is_write = cip_is_write(service)

    # Parse request path (for requests, not responses)
    if not is_response(service) and len(data) > offset + 1:
        path_size = data[offset + 1]  # in 16-bit words
        path_offset = offset + 2
        _parse_epath(data, path_offset, path_size * 2, req)


def _parse_epath(data, offset, byte_len, req):
    """Parse CIP EPATH (Electronic Path) to extract class/instance/tag."""
    i = offset
    end = min(offset + byte_len, len(data))

    while i < end - 1:
        segment_type = data[i]

        # Logical segment: Class ID (0x20 = 8-bit, 0x21 = 16-bit)
        if segment_type == 0x20 and i + 1 < end:
            req.cip_class = data[i + 1]
            req.cip_class_name = CIP_CLASSES.get(req.cip_class, f"Class_0x{req.cip_class:02X}")
            i += 2
        elif segment_type == 0x21 and i + 3 < end:
            req.cip_class = struct.unpack('<H', data[i+2:i+4])[0]
            req.cip_class_name = CIP_CLASSES.get(req.cip_class, f"Class_0x{req.cip_class:04X}")
            i += 4
        # Logical segment: Instance ID
        elif segment_type == 0x24 and i + 1 < end:
            req.cip_instance = data[i + 1]
            i += 2
        elif segment_type == 0x25 and i + 3 < end:
            req.cip_instance = struct.unpack('<H', data[i+2:i+4])[0]
            i += 4
        # ANSI Extended Symbolic Segment (0x91 = named tag)
        elif segment_type == 0x91 and i + 1 < end:
            tag_len = data[i + 1]
            tag_start = i + 2
            if tag_start + tag_len <= end:
                req.tag_name = data[tag_start:tag_start+tag_len].decode('ascii', errors='replace')
            # Pad to even boundary
            i = tag_start + tag_len + (tag_len % 2)
        else:
            i += 1


# ═══════════════════════════════════════════════════════════════════════
#  FRAME BUILDER (for testing)
# ═══════════════════════════════════════════════════════════════════════

def build_enip_header(command, data_len, session=0x01020304, status=0):
    """Build 24-byte ENIP encapsulation header."""
    return struct.pack('<HHIIQ', command, data_len, session, status, 0) + struct.pack('<I', 0)


def build_register_session():
    """Build RegisterSession request."""
    data = struct.pack('<HH', 1, 0)  # protocol version 1, options 0
    return build_enip_header(0x0065, len(data), session=0) + data


def build_cip_request(service, path_bytes, request_data=b''):
    """Wrap a CIP message in SendRRData."""
    # CIP message: service + path_size + path + data
    path_size = len(path_bytes) // 2
    cip_msg = bytes([service, path_size]) + path_bytes + request_data

    # CPF: item count 2, null address item, unconnected data item
    cpf = struct.pack('<H', 2)                    # item count
    cpf += struct.pack('<HH', 0x0000, 0)          # null address item
    cpf += struct.pack('<HH', 0x00B2, len(cip_msg))  # unconnected data item
    cpf += cip_msg

    # SendRRData: interface handle (0) + timeout (0) + CPF
    rr_data = struct.pack('<IH', 0, 0) + cpf

    return build_enip_header(0x006F, len(rr_data)) + rr_data


def build_read_tag(tag_name):
    """Build ReadTag (0x4C) request for a named tag."""
    tag_bytes = tag_name.encode('ascii')
    # EPATH: ANSI symbolic segment
    path = bytes([0x91, len(tag_bytes)]) + tag_bytes
    if len(tag_bytes) % 2:
        path += b'\x00'  # pad to even
    # Request data: number of elements to read (1)
    request_data = struct.pack('<H', 1)
    return build_cip_request(0x4C, path, request_data)


def build_write_tag(tag_name, value=0):
    """Build WriteTag (0x4D) request — DANGEROUS."""
    tag_bytes = tag_name.encode('ascii')
    path = bytes([0x91, len(tag_bytes)]) + tag_bytes
    if len(tag_bytes) % 2:
        path += b'\x00'
    # Request data: data type (0x00C4 = DINT) + element count + value
    request_data = struct.pack('<HH', 0x00C4, 1) + struct.pack('<i', value)
    return build_cip_request(0x4D, path, request_data)


def build_reset_service():
    """Build Reset (0x05) to Identity object — CRITICAL."""
    # EPATH: Class 0x01 (Identity), Instance 1
    path = bytes([0x20, 0x01, 0x24, 0x01])
    return build_cip_request(0x05, path)


def build_stop_service():
    """Build Stop (0x07) to Control Supervisor — CRITICAL (stops motor)."""
    # EPATH: Class 0x29 (Control Supervisor), Instance 1
    path = bytes([0x20, 0x29, 0x24, 0x01])
    return build_cip_request(0x07, path)


def build_list_identity():
    """Build ListIdentity discovery request."""
    return build_enip_header(0x0063, 0, session=0)


# ═══════════════════════════════════════════════════════════════════════
#  STANDALONE TEST
# ═══════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    G = '\033[92m'; R = '\033[91m'; Y = '\033[93m'; C = '\033[96m'
    B = '\033[1m'; D = '\033[2m'; N = '\033[0m'

    print(f"{C}╔══════════════════════════════════════════════════════╗{N}")
    print(f"{C}║  Aegis Forge — EtherNet/IP CIP Parser Test          ║{N}")
    print(f"{C}╚══════════════════════════════════════════════════════╝{N}")
    print()

    tests = [
        ("RegisterSession", build_register_session()),
        ("ListIdentity (discovery)", build_list_identity()),
        ("ReadTag 'Motor1_Speed'", build_read_tag("Motor1_Speed")),
        ("WriteTag 'Motor1_Speed' = 3000 — DANGEROUS", build_write_tag("Motor1_Speed", 3000)),
        ("Reset Identity — CRITICAL", build_reset_service()),
        ("Stop Motor (Control Supervisor) — CRITICAL", build_stop_service()),
    ]

    for name, frame in tests:
        req = parse_enip(frame, "10.0.1.50", 51000, "10.0.2.100", 44818)
        if req:
            risk_color = G if req.risk == "safe" else Y if req.risk == "discovery" else R
            print(f"  {B}{name}{N}")
            print(f"    ENIP cmd:  {C}{req.command_name}{N}")
            if req.has_cip:
                print(f"    CIP svc:   {C}{req.cip_service_name}{N}")
                if req.cip_class_name:
                    print(f"    Class:     {req.cip_class_name}")
                if req.tag_name:
                    print(f"    Tag:       {B}{req.tag_name}{N}")
            print(f"    Risk:      {risk_color}{req.risk}{N}")
            print(f"    Write:     {'Yes' if req.is_write else 'No'}")
            print()
        else:
            print(f"  {R}✗ Parse failed: {name}{N}\n")
