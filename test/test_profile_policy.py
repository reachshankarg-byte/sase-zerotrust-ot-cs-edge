"""Tests for the profile-driven Modbus policy and the proxy's fixed built-in rules.

Run from this directory:  python3 -m pytest -q test_profile_policy.py
"""

import json
import os
import struct
import sys
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from profile_policy import (PolicyError, ProfilePolicy, exception_frame,  # noqa: E402
                            parse_request, response_register_values)

FIXTURE = os.path.join(HERE, "fixtures", "hx200.policy.json")
SCADA, ENG = "10.20.0.10", "10.20.0.50"


def frame(fc, body, tid=7, unit=1):
    pdu = bytes([fc]) + body
    return struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit) + pdu


def read(fc, address, count):
    return parse_request(frame(fc, struct.pack(">HH", address, count)))


def write_sp(value_c):
    return parse_request(frame(6, struct.pack(">HH", 100, round(value_c / 0.1))))


@pytest.fixture()
def policy():
    return ProfilePolicy.load(FIXTURE)


# ---- parsing -----------------------------------------------------------------

def test_parse_read_and_write():
    r = read(4, 0, 2)
    assert (r.tid, r.unit_id, r.fc, r.address, r.count) == (7, 1, 4, 0, 2)
    w = write_sp(57.5)
    assert (w.fc, w.address, w.count, w.values) == (6, 100, 1, [575])


def test_single_coil_write_value_is_not_a_quantity():
    w = parse_request(frame(5, struct.pack(">HH", 1, 0xFF00)))
    assert (w.address, w.count, w.values) == (1, 1, [1])


def test_unknown_code_parses_without_address():
    r = parse_request(frame(8, b"\x00\x04\x00\x00"))
    assert r.fc == 8 and r.address is None and r.kind is None


def test_malformed_frame_raises():
    with pytest.raises(PolicyError):
        parse_request(b"\x00\x01\x00")


def test_exception_frame_keeps_transaction_and_unit():
    data = frame(6, struct.pack(">HH", 100, 950), tid=42, unit=3)
    assert exception_frame(data, 6, 0x03) == struct.pack(">HHHBBB", 42, 0, 3, 3, 0x86, 0x03)


def test_response_values():
    resp = struct.pack(">HHHBBB", 1, 0, 5, 1, 3, 2) + struct.pack(">H", 550)
    assert response_register_values(resp) == [550]


# ---- decisions -------------------------------------------------------------------

def test_policy_file_must_default_to_deny():
    data = json.load(open(FIXTURE))
    data["default"] = "allow"
    with pytest.raises(PolicyError):
        ProfilePolicy(data)


def test_allowed_read(policy):
    d = policy.decide(SCADA, read(4, 0, 2))
    assert (d.allow, d.reason, d.rule, d.actor) == (True, "allowed", "AA-READ-PROCESS", "AC-SCADA")


def test_unknown_actor(policy):
    assert policy.decide("10.20.0.99", read(4, 0, 2)).reason == "unknown_actor"


@pytest.mark.parametrize("fc,body", [(8, b"\x00\x04\x00\x00"), (90, b"\x00\x01")])
def test_forbidden_codes(policy, fc, body):
    d = policy.decide(SCADA, parse_request(frame(fc, body)))
    assert (d.allow, d.reason) == (False, "forbidden_function")


def test_read_only_actor_cannot_write(policy):
    assert policy.decide(ENG, write_sp(50)).reason == "not_authorized"


def test_undeclared_register(policy):
    assert policy.decide(SCADA, read(4, 0, 3)).reason == "not_authorized"


def test_unauthorized_function_code_on_declared_register(policy):
    w = parse_request(frame(16, struct.pack(">HHB", 100, 1, 2) + struct.pack(">H", 560)))
    assert policy.decide(SCADA, w).reason == "not_authorized"


def test_value_and_step_checks(policy):
    assert policy.decide(SCADA, write_sp(56)).reason == "current_value_unknown"
    readback = struct.pack(">HHHBBB", 1, 0, 5, 1, 3, 2) + struct.pack(">H", 550)
    policy.observe(read(3, 100, 1), readback)
    assert policy.decide(SCADA, write_sp(81)).reason == "out_of_range"
    assert policy.decide(SCADA, write_sp(19)).reason == "out_of_range"
    assert policy.decide(SCADA, write_sp(61)).reason == "step_exceeded"
    d = policy.decide(SCADA, write_sp(57.5))
    assert d.allow and d.rule == "AA-WRITE-SP"


def test_rate_limit(policy):
    results = [policy.decide(SCADA, read(2, 0, 1)).allow for _ in range(4)]
    assert results == [True, True, False, False]       # 2/s: burst of 2
    time.sleep(0.6)
    assert policy.decide(SCADA, read(2, 0, 1)).allow


# ---- the proxy's built-in rules (no --policy) --------------------------------------

def test_builtin_rules_refuse_unknown_function_codes():
    import dpi_multi_proxy as proxy
    for fc in (8, 17, 43, 90):
        allowed, _, rule = proxy.modbus_policy("10.0.1.20", 1, fc, 4, 0)
        assert (allowed, rule) == (False, "modbus_fc"), fc
    assert proxy.modbus_policy("10.0.1.20", 1, 3, 0, 10)[0]


def test_builtin_single_register_write_is_not_read_as_a_quantity(tmp_path):
    import dpi_multi_proxy as proxy
    p = proxy.MultiProtocolProxy(0, ("127.0.0.1", 1), 0, 0, 0, ("127.0.0.1", 1), 30,
                                 str(tmp_path / "ledger.jsonl"), protocols=("modbus",))
    data = frame(6, struct.pack(">HH", 40, 600))
    allowed, reason, rule, code, *_ = p._modbus_decide("10.0.1.30", data)
    # Before the fix, the value 600 was read as a quantity (registers 40..639) and refused as out of range.
    assert rule != "modbus_write_range"
