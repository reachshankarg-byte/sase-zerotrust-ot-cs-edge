#!/usr/bin/env python3
"""
Aegis Forge — BACnet/IP Protocol Parser

Parses BACnet/IP packets for deep packet inspection. BACnet is the dominant
protocol for Building Management Systems (BMS) controlling HVAC, lighting,
elevators, fire suppression, and physical access in data centers and
commercial buildings.

BACnet/IP frame structure:
    [BVLC Header (4 bytes)] [NPDU (variable)] [APDU (variable)]

    BVLC: Type(1) | Function(1) | Length(2)
    NPDU: Version(1) | Control(1) | [routing info]
    APDU: PDU-Type(4 bits) | [service-specific fields]

Banking relevance:
    - Data center HVAC chillers controlled via BACnet
    - UPS monitoring systems use BACnet for status
    - Building access control integrated with BACnet
    - Fire suppression and elevator control

    Unauthorized WriteProperty to a chiller setpoint = thermal shutdown
    = millions in downtime (Equinix Singapore incident)
"""

import struct
import time
from datetime import datetime
from enum import IntEnum

# ─── BVLC Functions ──────────────────────────────────────────────────
class BVLCFunction(IntEnum):
    RESULT = 0x00
    WRITE_BDT = 0x01
    READ_BDT = 0x02
    READ_BDT_ACK = 0x03
    FORWARDED_NPDU = 0x04
    REGISTER_FD = 0x05
    READ_FD_TABLE = 0x06
    READ_FD_TABLE_ACK = 0x07
    DELETE_FD_ENTRY = 0x08
    DISTRIBUTE_BROADCAST = 0x09
    ORIGINAL_UNICAST = 0x0A
    ORIGINAL_BROADCAST = 0x0B

BVLC_NAMES = {
    0x00: "Result", 0x01: "Write-BDT", 0x02: "Read-BDT",
    0x03: "Read-BDT-Ack", 0x04: "Forwarded-NPDU",
    0x05: "Register-FD", 0x06: "Read-FD-Table",
    0x07: "Read-FD-Table-Ack", 0x08: "Delete-FD-Entry",
    0x09: "Distribute-Broadcast", 0x0A: "Original-Unicast",
    0x0B: "Original-Broadcast",
}

# ─── APDU PDU Types ──────────────────────────────────────────────────
class PDUType(IntEnum):
    CONFIRMED_REQUEST = 0
    UNCONFIRMED_REQUEST = 1
    SIMPLE_ACK = 2
    COMPLEX_ACK = 3
    SEGMENT_ACK = 4
    ERROR = 5
    REJECT = 6
    ABORT = 7

PDU_TYPE_NAMES = {
    0: "Confirmed-Request", 1: "Unconfirmed-Request",
    2: "Simple-ACK", 3: "Complex-ACK", 4: "Segment-ACK",
    5: "Error", 6: "Reject", 7: "Abort",
}

# ─── BACnet Confirmed Services ──────────────────────────────────────
# These are the service choices for Confirmed-Request PDUs
CONFIRMED_SERVICES = {
    0: "AcknowledgeAlarm",
    1: "ConfirmedCOVNotification",
    2: "ConfirmedEventNotification",
    3: "GetAlarmSummary",
    4: "GetEnrollmentSummary",
    5: "SubscribeCOV",
    6: "AtomicReadFile",
    7: "AtomicWriteFile",
    8: "AddListElement",
    9: "RemoveListElement",
    10: "CreateObject",
    11: "DeleteObject",
    12: "ReadProperty",
    13: "ReadPropertyConditional",
    14: "ReadPropertyMultiple",
    15: "WriteProperty",
    16: "WritePropertyMultiple",
    17: "DeviceCommunicationControl",
    18: "ConfirmedPrivateTransfer",
    19: "ConfirmedTextMessage",
    20: "ReinitializeDevice",
    21: "VTOpen",
    22: "VTClose",
    23: "VTData",
    26: "ReadRange",
    27: "LifeSafetyOperation",
    28: "SubscribeCOVProperty",
    29: "GetEventInformation",
}

# ─── BACnet Unconfirmed Services ─────────────────────────────────────
UNCONFIRMED_SERVICES = {
    0: "IAm",
    1: "IHave",
    2: "UnconfirmedCOVNotification",
    3: "UnconfirmedEventNotification",
    4: "UnconfirmedPrivateTransfer",
    5: "UnconfirmedTextMessage",
    6: "TimeSynchronization",
    7: "WhoHas",
    8: "WhoIs",
    9: "UTCTimeSynchronization",
    10: "WriteGroup",
}

# ─── Risk Classification ─────────────────────────────────────────────
SAFE_SERVICES = {12, 14, 26, 3, 4, 29}  # Read operations
DISCOVERY_SERVICES = {5, 1, 28}  # Subscribe/COV (monitoring)
WRITE_SERVICES = {15, 16, 7, 8, 9, 10, 11}  # Modify state
CRITICAL_SERVICES = {17, 20, 27}  # Device control / safety
UNCONFIRMED_SAFE = {0, 1, 2, 3, 8, 7}  # IAm, WhoIs, notifications
UNCONFIRMED_WRITE = {10}  # WriteGroup
UNCONFIRMED_DANGEROUS = set()

def service_risk(pdu_type, service_choice):
    """Classify risk level of a BACnet service."""
    if pdu_type == PDUType.CONFIRMED_REQUEST:
        if service_choice in SAFE_SERVICES:
            return "safe"
        elif service_choice in DISCOVERY_SERVICES:
            return "discovery"
        elif service_choice in WRITE_SERVICES:
            return "dangerous"
        elif service_choice in CRITICAL_SERVICES:
            return "critical"
        return "unknown"
    elif pdu_type == PDUType.UNCONFIRMED_REQUEST:
        if service_choice in UNCONFIRMED_SAFE:
            return "safe"
        elif service_choice in UNCONFIRMED_WRITE:
            return "dangerous"
        return "discovery"
    else:
        # ACKs, errors — generally safe (responses)
        return "safe"

def is_write_service(pdu_type, service_choice):
    """Check if service modifies device state."""
    if pdu_type == PDUType.CONFIRMED_REQUEST:
        return service_choice in WRITE_SERVICES or service_choice in CRITICAL_SERVICES
    elif pdu_type == PDUType.UNCONFIRMED_REQUEST:
        return service_choice in UNCONFIRMED_WRITE
    return False


# ─── BACnet Object Types ─────────────────────────────────────────────
OBJECT_TYPES = {
    0: "AnalogInput", 1: "AnalogOutput", 2: "AnalogValue",
    3: "BinaryInput", 4: "BinaryOutput", 5: "BinaryValue",
    8: "Device", 10: "File", 13: "MultistateInput",
    14: "MultistateOutput", 19: "MultistateValue",
    17: "Schedule", 6: "Calendar", 15: "NotificationClass",
    12: "Loop", 16: "Program",
}


# ═══════════════════════════════════════════════════════════════════════
#  PARSED REQUEST
# ═══════════════════════════════════════════════════════════════════════

class ParsedBACnetRequest:
    """Fully parsed BACnet/IP request for policy evaluation."""

    def __init__(self):
        self.timestamp = datetime.now()
        self.src_ip = ""
        self.src_port = 0
        self.dst_ip = ""
        self.dst_port = 47808

        # BVLC
        self.bvlc_type = 0x81
        self.bvlc_function = 0
        self.bvlc_length = 0

        # NPDU
        self.npdu_version = 1
        self.npdu_control = 0
        self.has_dnet = False
        self.dnet = 0
        self.has_snet = False
        self.snet = 0

        # APDU
        self.pdu_type = 0
        self.service_choice = 0
        self.invoke_id = 0

        # Decoded fields
        self.service_name = ""
        self.risk = ""
        self.is_write = False

        # For ReadProperty/WriteProperty
        self.object_type = None
        self.object_instance = None
        self.property_id = None

    def to_opa_input(self):
        """Convert to OPA-compatible input map."""
        return {
            "protocol": "bacnet",
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "bvlc_function": self.bvlc_function,
            "pdu_type": self.pdu_type,
            "pdu_type_name": PDU_TYPE_NAMES.get(self.pdu_type, "Unknown"),
            "service_choice": self.service_choice,
            "service_name": self.service_name,
            "risk": self.risk,
            "is_write": self.is_write,
            "object_type": self.object_type,
            "object_type_name": OBJECT_TYPES.get(self.object_type, "Unknown") if self.object_type is not None else None,
            "object_instance": self.object_instance,
            "property_id": self.property_id,
            "timestamp": int(self.timestamp.timestamp()),
            "hour_of_day": self.timestamp.hour,
            "day_of_week": self.timestamp.strftime("%A"),
        }


# ═══════════════════════════════════════════════════════════════════════
#  PARSER
# ═══════════════════════════════════════════════════════════════════════

def parse_bacnet_ip(data, src_ip="", src_port=0, dst_ip="", dst_port=47808):
    """
    Parse a BACnet/IP UDP payload.
    Returns a ParsedBACnetRequest or None on parse failure.
    """
    if len(data) < 4:
        return None

    req = ParsedBACnetRequest()
    req.src_ip = src_ip
    req.src_port = src_port
    req.dst_ip = dst_ip
    req.dst_port = dst_port

    # ── BVLC Header (4 bytes) ──
    req.bvlc_type = data[0]
    if req.bvlc_type != 0x81:
        return None  # Not BACnet/IP

    req.bvlc_function = data[1]
    req.bvlc_length = struct.unpack('>H', data[2:4])[0]

    # For Original-Unicast and Original-Broadcast, NPDU follows at byte 4
    if req.bvlc_function not in (0x0A, 0x0B, 0x04, 0x09):
        # Management frames — no NPDU/APDU
        req.service_name = BVLC_NAMES.get(req.bvlc_function, f"BVLC_0x{req.bvlc_function:02X}")
        req.risk = "discovery"
        return req

    # Skip forwarded NPDU's extra 6 bytes (IP + port)
    npdu_offset = 4
    if req.bvlc_function == 0x04:
        npdu_offset = 10

    if len(data) < npdu_offset + 2:
        return req

    # ── NPDU ──
    req.npdu_version = data[npdu_offset]
    req.npdu_control = data[npdu_offset + 1]

    apdu_offset = npdu_offset + 2

    # Parse routing info if present
    if req.npdu_control & 0x20:  # DNET present
        if len(data) > apdu_offset + 3:
            req.has_dnet = True
            req.dnet = struct.unpack('>H', data[apdu_offset:apdu_offset+2])[0]
            dlen = data[apdu_offset + 2]
            apdu_offset += 3 + dlen

    if req.npdu_control & 0x08:  # SNET present
        if len(data) > apdu_offset + 3:
            req.has_snet = True
            req.snet = struct.unpack('>H', data[apdu_offset:apdu_offset+2])[0]
            slen = data[apdu_offset + 2]
            apdu_offset += 3 + slen

    if req.npdu_control & 0x01:  # Hop count present
        apdu_offset += 1

    # Check if this is a network layer message (no APDU)
    if req.npdu_control & 0x80:
        req.service_name = "NetworkLayerMessage"
        req.risk = "discovery"
        return req

    if len(data) <= apdu_offset:
        return req

    # ── APDU ──
    apdu_byte0 = data[apdu_offset]
    req.pdu_type = (apdu_byte0 >> 4) & 0x0F

    if req.pdu_type == PDUType.CONFIRMED_REQUEST:
        # Confirmed: byte0[7:4]=type, byte1=max-segs+max-resp, byte2=invokeID, byte3=serviceChoice
        if len(data) > apdu_offset + 3:
            req.invoke_id = data[apdu_offset + 2]
            req.service_choice = data[apdu_offset + 3]
            req.service_name = CONFIRMED_SERVICES.get(
                req.service_choice, f"ConfirmedService_{req.service_choice}")

            # Try to parse object identifier for ReadProperty/WriteProperty
            if req.service_choice in (12, 14, 15, 16) and len(data) > apdu_offset + 7:
                _parse_object_id(data, apdu_offset + 4, req)

    elif req.pdu_type == PDUType.UNCONFIRMED_REQUEST:
        # Unconfirmed: byte0[7:4]=type, byte1=serviceChoice
        if len(data) > apdu_offset + 1:
            req.service_choice = data[apdu_offset + 1]
            req.service_name = UNCONFIRMED_SERVICES.get(
                req.service_choice, f"UnconfirmedService_{req.service_choice}")

    elif req.pdu_type in (PDUType.SIMPLE_ACK, PDUType.COMPLEX_ACK):
        if len(data) > apdu_offset + 2:
            req.invoke_id = data[apdu_offset + 1]
            req.service_choice = data[apdu_offset + 2]
            req.service_name = CONFIRMED_SERVICES.get(
                req.service_choice, f"Service_{req.service_choice}") + "-ACK"

    elif req.pdu_type == PDUType.ERROR:
        if len(data) > apdu_offset + 2:
            req.invoke_id = data[apdu_offset + 1]
            req.service_choice = data[apdu_offset + 2]
            req.service_name = f"Error-{CONFIRMED_SERVICES.get(req.service_choice, str(req.service_choice))}"

    else:
        req.service_name = PDU_TYPE_NAMES.get(req.pdu_type, f"PDU_0x{req.pdu_type:X}")

    # Classify risk
    req.risk = service_risk(req.pdu_type, req.service_choice)
    req.is_write = is_write_service(req.pdu_type, req.service_choice)

    return req


def _parse_object_id(data, offset, req):
    """Try to extract BACnet object identifier from APDU payload."""
    try:
        # BACnet uses ASN.1-like context tags
        # Look for context tag 0 (objectIdentifier) = 0x0C followed by 4 bytes
        i = offset
        while i < len(data) - 4:
            if data[i] == 0x0C:  # Context tag 0, constructed, length 4
                obj_bytes = struct.unpack('>I', data[i+1:i+5])[0]
                req.object_type = (obj_bytes >> 22) & 0x3FF
                req.object_instance = obj_bytes & 0x3FFFFF
                break
            i += 1
    except (struct.error, IndexError):
        pass


# ═══════════════════════════════════════════════════════════════════════
#  FRAME BUILDER (for testing)
# ═══════════════════════════════════════════════════════════════════════

def build_bacnet_confirmed(invoke_id, service_choice, service_data=b'',
                           bvlc_func=0x0A):
    """Build a BACnet/IP Confirmed-Request frame."""
    # APDU: Confirmed-Request
    apdu = bytes([
        0x00,           # PDU type 0 = Confirmed-Request, no segmentation
        0x05,           # max-segments=0, max-response=1476
        invoke_id,
        service_choice,
    ]) + service_data

    # NPDU
    npdu = bytes([0x01, 0x04])  # version=1, control: expecting reply

    # BVLC
    total_len = 4 + len(npdu) + len(apdu)
    bvlc = bytes([0x81, bvlc_func]) + struct.pack('>H', total_len)

    return bvlc + npdu + apdu


def build_bacnet_unconfirmed(service_choice, service_data=b'',
                              bvlc_func=0x0B):
    """Build a BACnet/IP Unconfirmed-Request frame."""
    apdu = bytes([0x10, service_choice]) + service_data
    npdu = bytes([0x01, 0x00])
    total_len = 4 + len(npdu) + len(apdu)
    bvlc = bytes([0x81, bvlc_func]) + struct.pack('>H', total_len)
    return bvlc + npdu + apdu


def build_read_property(invoke_id, object_type, instance, property_id):
    """Build ReadProperty request."""
    obj_id = ((object_type & 0x3FF) << 22) | (instance & 0x3FFFFF)
    service_data = bytes([0x0C]) + struct.pack('>I', obj_id) + bytes([0x19, property_id])
    return build_bacnet_confirmed(invoke_id, 12, service_data)


def build_write_property(invoke_id, object_type, instance, property_id, value_bytes=b'\x44\x00\x00\x00\x00'):
    """Build WriteProperty request."""
    obj_id = ((object_type & 0x3FF) << 22) | (instance & 0x3FFFFF)
    service_data = bytes([0x0C]) + struct.pack('>I', obj_id) + bytes([0x19, property_id, 0x3E]) + value_bytes + bytes([0x3F])
    return build_bacnet_confirmed(invoke_id, 15, service_data)


def build_reinitialize_device(invoke_id, state=1):
    """Build ReinitializeDevice request (CRITICAL - reboots device)."""
    service_data = bytes([0x09, state])
    return build_bacnet_confirmed(invoke_id, 20, service_data)


def build_device_comm_control(invoke_id, duration=0, state=0):
    """Build DeviceCommunicationControl (CRITICAL - disables device)."""
    service_data = bytes([0x09, duration, 0x19, state])
    return build_bacnet_confirmed(invoke_id, 17, service_data)


def build_who_is():
    """Build WhoIs broadcast (discovery - safe)."""
    return build_bacnet_unconfirmed(8)


def build_i_am(device_instance=1234):
    """Build IAm response."""
    obj_id = ((8 & 0x3FF) << 22) | (device_instance & 0x3FFFFF)
    service_data = bytes([0xC4]) + struct.pack('>I', obj_id) + bytes([
        0x22, 0x01, 0xE0,  # maxAPDUlength = 480
        0x91, 0x03,        # segmentation = no-segmentation
        0x21, 0x01,        # vendorID = 1
    ])
    return build_bacnet_unconfirmed(0, service_data)


# ═══════════════════════════════════════════════════════════════════════
#  STANDALONE TEST
# ═══════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    G = '\033[92m'; R = '\033[91m'; Y = '\033[93m'; C = '\033[96m'
    B = '\033[1m'; D = '\033[2m'; N = '\033[0m'

    print(f"{C}╔══════════════════════════════════════════════════════╗{N}")
    print(f"{C}║  Aegis Forge — BACnet/IP Parser Test                ║{N}")
    print(f"{C}╚══════════════════════════════════════════════════════╝{N}")
    print()

    tests = [
        ("WhoIs (discovery)", build_who_is()),
        ("ReadProperty (AnalogInput:1, PresentValue)",
         build_read_property(1, 0, 1, 85)),
        ("WriteProperty (AnalogOutput:5, PresentValue) — DANGEROUS",
         build_write_property(2, 1, 5, 85)),
        ("ReinitializeDevice — CRITICAL",
         build_reinitialize_device(3, 1)),
        ("DeviceCommunicationControl — CRITICAL",
         build_device_comm_control(4, 0, 2)),
    ]

    for name, frame in tests:
        req = parse_bacnet_ip(frame, "10.0.1.50", 47808, "10.0.2.100", 47808)
        if req:
            risk_color = G if req.risk == "safe" else Y if req.risk == "discovery" else R
            print(f"  {B}{name}{N}")
            print(f"    Service:  {C}{req.service_name}{N}")
            print(f"    PDU type: {PDU_TYPE_NAMES.get(req.pdu_type, '?')}")
            print(f"    Risk:     {risk_color}{req.risk}{N}")
            print(f"    Write:    {'Yes' if req.is_write else 'No'}")
            if req.object_type is not None:
                print(f"    Object:   {OBJECT_TYPES.get(req.object_type, '?')}:{req.object_instance}")
            print()
        else:
            print(f"  {R}✗ Parse failed: {name}{N}")
            print()
