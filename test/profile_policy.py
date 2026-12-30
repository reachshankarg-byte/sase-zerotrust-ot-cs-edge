#!/usr/bin/env python3
"""
Aegis Forge — profile-driven Modbus policy

Loads a compiled assurance-profile policy (policy.json, produced by
`aegis-assurance compile`) and decides on each Modbus/TCP request.

Decision order (first match wins):
    1. Source address not a declared actor     -> deny  unknown_actor
    2. Function code forbidden                 -> deny  forbidden_function
    3. No allow-list rule for actor + function
       code + every addressed register         -> deny  not_authorized
    4. Write value outside its declared range  -> deny  out_of_range
    5. Current value unknown (step limit set)  -> deny  current_value_unknown
    6. Write step larger than declared         -> deny  step_exceeded
    7. Rule's rate exceeded                    -> deny  rate_limited
    8. Otherwise                               -> allow allowed

Anything not explicitly allowed is denied. This module has no dependency on
the assurance lab; the proxy only needs the policy file.
"""

import json
import struct
import threading
import time

POLICY_VERSION = "0.1"

READ_BITS = {1, 2}
READ_WORDS = {3, 4}
WRITE_SINGLE = {5, 6}
WRITE_MULTI = {15, 16}
KIND_FOR_CODE = {1: "coil", 5: "coil", 15: "coil", 2: "discrete_input",
                 3: "holding_register", 6: "holding_register", 16: "holding_register",
                 4: "input_register"}
WRITE_CODES = WRITE_SINGLE | WRITE_MULTI

# Modbus exception code returned for each denial reason
EXCEPTION_FOR = {
    "unknown_actor": 0x01, "forbidden_function": 0x01, "not_authorized": 0x01, "malformed": 0x01,
    "out_of_range": 0x03, "step_exceeded": 0x03, "current_value_unknown": 0x03,
    "rate_limited": 0x06,
}


class PolicyError(Exception):
    pass


class ModbusRequest:
    """A parsed Modbus/TCP request: MBAP header plus PDU."""

    __slots__ = ("tid", "unit_id", "fc", "address", "count", "values", "kind")

    def __init__(self, tid, unit_id, fc, address=None, count=None, values=None):
        self.tid, self.unit_id, self.fc = tid, unit_id, fc
        self.address, self.count, self.values = address, count, values or []
        self.kind = KIND_FOR_CODE.get(fc)

    @property
    def is_write(self):
        return self.fc in WRITE_CODES

    def addresses(self):
        if self.address is None:
            return []
        return list(range(self.address, self.address + (self.count or 1)))

    def summary(self):
        out = {"tid": self.tid, "unit_id": self.unit_id, "fc": self.fc}
        if self.address is not None:
            out["address"], out["quantity"] = self.address, self.count
        if self.values:
            out["values"] = list(self.values)
        return out


def parse_request(frame):
    """Parse one Modbus/TCP request frame. Raises PolicyError if malformed."""
    if len(frame) < 8:
        raise PolicyError("frame shorter than MBAP header + function code")
    tid, proto, length, unit_id = struct.unpack(">HHHB", frame[:7])
    if proto != 0:
        raise PolicyError(f"protocol id {proto} is not Modbus")
    pdu = frame[7:6 + length]
    fc, body = pdu[0], pdu[1:]
    try:
        if fc in READ_BITS | READ_WORDS:
            address, count = struct.unpack(">HH", body[:4])
            return ModbusRequest(tid, unit_id, fc, address, count)
        if fc == 5:
            address, value = struct.unpack(">HH", body[:4])
            if value not in (0x0000, 0xFF00):
                raise PolicyError("coil value must be 0x0000 or 0xFF00")
            return ModbusRequest(tid, unit_id, fc, address, 1, [1 if value == 0xFF00 else 0])
        if fc == 6:
            address, value = struct.unpack(">HH", body[:4])
            return ModbusRequest(tid, unit_id, fc, address, 1, [value])
        if fc == 15:
            address, count, nbytes = struct.unpack(">HHB", body[:5])
            bits = [(body[5 + i // 8] >> (i % 8)) & 1 for i in range(count)]
            return ModbusRequest(tid, unit_id, fc, address, count, bits)
        if fc == 16:
            address, count, nbytes = struct.unpack(">HHB", body[:5])
            values = list(struct.unpack(f">{count}H", body[5:5 + 2 * count]))
            return ModbusRequest(tid, unit_id, fc, address, count, values)
    except (struct.error, IndexError) as exc:
        raise PolicyError(f"truncated PDU for function {fc}") from exc
    return ModbusRequest(tid, unit_id, fc)


def exception_frame(request_frame, fc, code):
    """Build a Modbus exception reply carrying the request's transaction and unit id."""
    tid, _, _, unit_id = struct.unpack(">HHHB", request_frame[:7])
    return struct.pack(">HHHBBB", tid, 0, 3, unit_id, (fc | 0x80) & 0xFF, code)


def response_register_values(response_frame):
    """Values from a normal FC3/FC4 response, else None."""
    if len(response_frame) < 9 or response_frame[7] & 0x80 or response_frame[7] not in READ_WORDS:
        return None
    n = response_frame[8] // 2
    return list(struct.unpack(f">{n}H", response_frame[9:9 + 2 * n]))


def _from_raw(raw, scale, signed):
    if signed and raw >= 0x8000:
        raw -= 0x10000
    return round(raw * scale, 6)


class Decision:
    __slots__ = ("allow", "reason", "rule", "boundary", "actor")

    def __init__(self, allow, reason, rule=None, boundary=None, actor=None):
        self.allow, self.reason, self.rule = allow, reason, rule
        self.boundary, self.actor = boundary, actor


class _Bucket:
    def __init__(self, rate):
        self.rate, self.capacity = rate, max(1.0, rate)
        self.tokens, self.stamp = self.capacity, time.monotonic()

    def take(self):
        now = time.monotonic()
        self.tokens = min(self.capacity, self.tokens + (now - self.stamp) * self.rate)
        self.stamp = now
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False


class ProfilePolicy:
    """Thread-safe decision point over a compiled policy."""

    def __init__(self, policy):
        if policy.get("policy_version") != POLICY_VERSION:
            raise PolicyError(f"unsupported policy_version {policy.get('policy_version')!r}")
        if policy.get("default") != "deny":
            raise PolicyError("policy default must be 'deny'")
        self.policy = policy
        self.profile_id = policy["profile_id"]
        self.profile_version = policy["profile_version"]
        self.profile_sha256 = policy["profile_sha256"]
        self.actors = dict(policy["actors"])
        self.rules = policy["rules"]
        self.limits = policy["write_limits"]
        self.forbidden = set(policy["forbidden_function_codes"])
        self.forbidden_boundaries = policy.get("forbidden_boundaries", {})
        self.buckets = {rule["id"]: _Bucket(rule["max_rate_per_s"]) for rule in self.rules}
        self.known = {}
        self.lock = threading.Lock()

    @classmethod
    def load(cls, path):
        with open(path) as handle:
            return cls(json.load(handle))

    def decide(self, src_ip, request):
        actor = self.actors.get(src_ip)
        if actor is None:
            return Decision(False, "unknown_actor")
        if request.fc in self.forbidden:
            return Decision(False, "forbidden_function", actor=actor,
                            boundary=self.forbidden_boundaries.get(str(request.fc)))
        rule = self._match(actor, request)
        if rule is None:
            return Decision(False, "not_authorized", actor=actor)
        with self.lock:
            if request.is_write:
                verdict = self._check_values(rule, request, actor)
                if verdict is not None:
                    return verdict
            if not self.buckets[rule["id"]].take():
                return Decision(False, "rate_limited", rule=rule["id"], actor=actor)
        return Decision(True, "allowed", rule=rule["id"], actor=actor)

    def observe(self, request, response_frame):
        """Learn current holding-register values from allowed reads and acknowledged writes."""
        if request.kind != "holding_register" or request.address is None:
            return
        if len(response_frame) >= 8 and response_frame[7] & 0x80:
            return
        values = response_register_values(response_frame) if request.fc == 3 else request.values
        if not values:
            return
        with self.lock:
            for offset, value in enumerate(values):
                self.known[f"holding_register:{request.address + offset}"] = value

    def _match(self, actor, request):
        addresses = set(request.addresses())
        if not addresses or request.kind is None:
            return None
        for rule in self.rules:
            if (rule["actor"] == actor and rule["function_code"] == request.fc
                    and rule["kind"] == request.kind and addresses <= set(rule["addresses"])):
                return rule
        return None

    def _check_values(self, rule, request, actor):
        for offset, raw in enumerate(request.values):
            key = f"{request.kind}:{request.address + offset}"
            limit = self.limits.get(key)
            if limit is None:
                continue
            value = _from_raw(raw, limit["scale"], limit["signed"])
            if "min" in limit and not limit["min"] <= value <= limit["max"]:
                return Decision(False, "out_of_range", rule["id"], limit["range_boundary"], actor)
            if "max_step" in limit:
                if key not in self.known:
                    return Decision(False, "current_value_unknown", rule["id"], limit["step_boundary"], actor)
                current = _from_raw(self.known[key], limit["scale"], limit["signed"])
                if abs(value - current) > limit["max_step"] + 1e-9:
                    return Decision(False, "step_exceeded", rule["id"], limit["step_boundary"], actor)
        return None
