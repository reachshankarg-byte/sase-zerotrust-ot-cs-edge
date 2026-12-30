#!/usr/bin/env python3
"""
Aegis Forge — Multi-Protocol DPI Proxy (Modbus TCP + BACnet/IP + EtherNet/IP)

Enforces zero trust policy on THREE OT protocols simultaneously:
    - Modbus TCP     (port 10503) — manufacturing PLCs, motor drives
    - BACnet/IP      (UDP 47809)  — data center BMS, HVAC, UPS
    - EtherNet/IP CIP (port 44819) — Allen-Bradley / Rockwell PLCs

All three share the same XDP ban_map, policy engine, and SHA-256 ledger.
A source banned on any protocol is dropped across all three.

Usage:
    # Simulators
    python3 sim_plc_server.py --port 1502 &
    python3 sim_bms_server.py --port 47808 &
    python3 sim_enip_server.py --port 44818 &

    # Multi-protocol proxy
    python3 dpi_multi_proxy.py

    # Test each protocol
    python3 sim_modbus_client.py --target 127.0.0.1 --port 10503 --scenario all
    python3 sim_bms_client.py --target 127.0.0.1 --port 47809 --scenario all
    python3 sim_enip_client.py --target 127.0.0.1 --port 44819 --scenario all
"""

import argparse
import hashlib
import json
import os
import socket
import struct
import sys
import threading
import time
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bpf_map import XDPEnforcer
from bacnet_parser import parse_bacnet_ip, PDUType, CONFIRMED_SERVICES, OBJECT_TYPES
from enip_parser import parse_enip, CIP_SERVICES, CIP_CLASSES
from profile_policy import (ProfilePolicy, PolicyError, parse_request as parse_modbus_request,
                            exception_frame, EXCEPTION_FOR)

G='\033[92m'; R='\033[91m'; Y='\033[93m'; C='\033[96m'
B='\033[1m'; D='\033[2m'; N='\033[0m'; M='\033[95m'

# ═══════════════════════════════════════════════════════════════════════
#  MODBUS POLICY
# ═══════════════════════════════════════════════════════════════════════
FC_NAMES={0x01:"ReadCoils",0x02:"ReadDiscreteInputs",0x03:"ReadHoldingRegisters",
          0x04:"ReadInputRegisters",0x05:"WriteSingleCoil",0x06:"WriteSingleRegister",
          0x08:"Diagnostics",0x0F:"WriteMultipleCoils",0x10:"WriteMultipleRegisters"}
READ_FCS={0x01,0x02,0x03,0x04,0x07}
WRITE_FCS={0x05,0x06,0x0F,0x10,0x17}
MODBUS_AUTHORIZED={"127.0.0.1","10.0.1.10","10.0.1.11","10.0.1.20","10.0.1.30","10.10.10.2"}
MODBUS_ENGINEERING={"10.0.1.30"}
MODBUS_READ_RANGES={1:[(0,99)],2:[(0,49)],3:[(0,199)]}
MODBUS_WRITE_RANGES={1:[(40,49)],3:[(100,119)]}

def modbus_policy(src_ip,unit_id,fc,start_addr,qty):
    end_addr=start_addr+qty-1 if qty>0 else start_addr
    is_write=fc in WRITE_FCS
    if src_ip not in MODBUS_AUTHORIZED:
        return False,f"unauthorized source {src_ip}","modbus_source"
    # Only known read and write codes may pass. Anything else (FC8 Diagnostics,
    # FC43, FC90 vendor programming, ...) used to fall through to the read branch
    # and be allowed as an "authorized read".
    if fc not in READ_FCS and fc not in WRITE_FCS:
        return False,f"function code {fc} not permitted","modbus_fc"
    if unit_id not in MODBUS_READ_RANGES:
        return False,f"unknown unit {unit_id}","modbus_unit"
    if not is_write:
        ranges=MODBUS_READ_RANGES.get(unit_id,[])
        if not any(start_addr>=lo and end_addr<=hi for lo,hi in ranges):
            return False,f"regs {start_addr}-{end_addr} out of range","modbus_read_range"
        return True,f"authorized read unit {unit_id}","modbus_allow"
    if src_ip not in MODBUS_ENGINEERING:
        return False,"write not permitted (not engineering)","modbus_write_src"
    now=datetime.now()
    if now.weekday()>4 or not(6<=now.hour<18):
        return False,"outside maintenance window","modbus_write_time"
    ranges=MODBUS_WRITE_RANGES.get(unit_id,[])
    if not ranges or not any(start_addr>=lo and end_addr<=hi for lo,hi in ranges):
        return False,f"write regs {start_addr}-{end_addr} out of range","modbus_write_range"
    return True,f"authorized write unit {unit_id}","modbus_write_allow"

# ═══════════════════════════════════════════════════════════════════════
#  BACNET POLICY
# ═══════════════════════════════════════════════════════════════════════
BACNET_AUTHORIZED={"127.0.0.1","10.0.1.10","10.0.1.20","10.0.1.40","10.10.10.2"}
BACNET_ENGINEERING={"10.0.1.40"}
BACNET_SAFE={12,14,26,3,4,29,5,1,28}
BACNET_WRITE={15,16,7,8,9,10,11}
BACNET_CRITICAL={17,20,27}

def bacnet_policy(src_ip,pdu_type,service_choice,obj_type=None,obj_instance=None):
    if src_ip not in BACNET_AUTHORIZED:
        return False,f"unauthorized source {src_ip}","bacnet_source"
    if pdu_type==PDUType.UNCONFIRMED_REQUEST:
        return True,"unconfirmed request allowed","bacnet_unconfirmed"
    if pdu_type in (PDUType.SIMPLE_ACK,PDUType.COMPLEX_ACK,PDUType.ERROR):
        return True,"response passthrough","bacnet_response"
    if pdu_type==PDUType.CONFIRMED_REQUEST:
        if service_choice in BACNET_CRITICAL:
            svc=CONFIRMED_SERVICES.get(service_choice,f"Service_{service_choice}")
            return False,f"{svc} is a critical operation — always denied","bacnet_critical"
        if service_choice in BACNET_WRITE:
            svc=CONFIRMED_SERVICES.get(service_choice,f"Service_{service_choice}")
            if src_ip not in BACNET_ENGINEERING:
                return False,f"{svc} not permitted (not BMS engineering)","bacnet_write_src"
            now=datetime.now()
            if now.weekday()>4 or not(6<=now.hour<18):
                return False,f"{svc} outside maintenance window","bacnet_write_time"
            return True,f"authorized {svc} from engineering","bacnet_write_allow"
        if service_choice in BACNET_SAFE:
            return True,"authorized read","bacnet_read"
        return False,f"unknown service {service_choice}","bacnet_unknown"
    return False,"unknown PDU type","bacnet_default"

# ═══════════════════════════════════════════════════════════════════════
#  ETHERNET/IP CIP POLICY
# ═══════════════════════════════════════════════════════════════════════
ENIP_AUTHORIZED={"127.0.0.1","10.0.1.10","10.0.1.20","10.0.1.30","10.10.10.2"}
ENIP_ENGINEERING={"10.0.1.30"}
ENIP_SAFE={0x01,0x03,0x0E,0x11,0x16,0x18,0x4C,0x52,0x54}
ENIP_WRITE={0x02,0x04,0x10,0x19,0x4D,0x4E,0x53,0x0D}
ENIP_CRITICAL={0x05,0x07,0x09,0x14,0x4B}
# Writable tag allowlist (only these tags may be written, by engineering)
ENIP_WRITABLE_TAGS={"Conveyor_Speed","Line_Status"}
# Safety-protected tags — writes ALWAYS denied
ENIP_PROTECTED_TAGS={"Emergency_Stop","Motor1_Running"}

def enip_policy(src_ip,enip_command,cip_service,has_cip,tag_name=""):
    if src_ip not in ENIP_AUTHORIZED:
        return False,f"unauthorized source {src_ip}","enip_source"
    if enip_command in (0x0065,0x0066,0x0063,0x0004,0x0064):
        return True,"session/discovery allowed","enip_session"
    if not has_cip:
        return True,"non-CIP command","enip_nocip"
    base=cip_service&0x7F
    if cip_service&0x80:
        return True,"CIP response passthrough","enip_response"
    if base in ENIP_CRITICAL:
        svc=CIP_SERVICES.get(base,f"Service_0x{base:02X}")
        return False,f"{svc} is a critical CIP operation — always denied","enip_critical"
    if base in ENIP_WRITE:
        svc=CIP_SERVICES.get(base,f"Service_0x{base:02X}")
        tag_str=f" tag '{tag_name}'" if tag_name else ""
        # Safety-protected tags: writes forbidden regardless of source
        if tag_name in ENIP_PROTECTED_TAGS:
            return False,f"{svc}{tag_str} — safety-protected tag, writes forbidden","enip_protected"
        if src_ip not in ENIP_ENGINEERING:
            return False,f"{svc}{tag_str} not permitted (not engineering)","enip_write_src"
        now=datetime.now()
        if now.weekday()>4 or not(6<=now.hour<18):
            return False,f"{svc}{tag_str} outside maintenance window","enip_write_time"
        if tag_name and tag_name not in ENIP_WRITABLE_TAGS:
            return False,f"tag '{tag_name}' not in writable allowlist","enip_write_tag"
        return True,f"authorized {svc}{tag_str} from engineering","enip_write_allow"
    if base in ENIP_SAFE:
        return True,"authorized CIP read","enip_read"
    return False,f"unknown CIP service 0x{base:02X}","enip_unknown"

# ═══════════════════════════════════════════════════════════════════════
#  LEDGER
# ═══════════════════════════════════════════════════════════════════════
class Ledger:
    def __init__(self,path="aegis_ledger.jsonl"):
        self.path=path
        self.lock=threading.Lock()
        # Resume the chain from an existing ledger instead of resetting it.
        # This is what makes the SHA-256 chain continuous across proxy restarts —
        # without it, every run starts a fresh chain (seq=1, prev_hash=genesis)
        # and appending to the same file produces a broken, unverifiable chain.
        self.seq,self.prev_hash=self._resume()
    def _resume(self):
        """Read the last entry (if any) and continue seq + prev_hash from it."""
        last=None
        if os.path.exists(self.path):
            try:
                with open(self.path) as f:
                    for line in f:
                        line=line.strip()
                        if line:
                            last=json.loads(line)
            except (json.JSONDecodeError, OSError):
                last=None
        if last and "seq" in last and "hash" in last:
            return int(last["seq"]), last["hash"]
        return 0, "0"*64
    def write(self,**kwargs):
        with self.lock:
            self.seq+=1
            entry={"seq":self.seq,"ts":datetime.now().isoformat(),
                   "prev_hash":self.prev_hash,**kwargs}
            # Hash is computed over the entry WITHOUT the hash field, sort_keys=True.
            # The verifier in compliance_report.py must recompute it identically.
            raw=json.dumps(entry,sort_keys=True)
            entry["hash"]=hashlib.sha256(raw.encode()).hexdigest()
            self.prev_hash=entry["hash"]
            with open(self.path,"a") as f:
                f.write(json.dumps(entry)+"\n")
            return entry

# ═══════════════════════════════════════════════════════════════════════
#  MULTI-PROTOCOL DPI PROXY
# ═══════════════════════════════════════════════════════════════════════
class MultiProtocolProxy:
    def __init__(self,modbus_port,modbus_backend,bacnet_port,bacnet_backend,
                 enip_port,enip_backend,ban_duration,ledger_path="aegis_ledger.jsonl",
                 policy=None,ban_mode="all",protocols=("modbus","bacnet","enip"),
                 quiet=False,client_idle_timeout=10,modbus_listen="0.0.0.0"):
        # policy: ProfilePolicy from a compiled policy.json, or None for the built-in rules.
        # ban_mode: "all" bans the source on every deny (original behaviour),
        #           "unknown" bans only sources that are not declared/authorized,
        #           "none" never bans; denied requests get a Modbus exception reply.
        self.policy=policy
        self.ban_mode=ban_mode
        self.protocols=set(protocols)
        self.quiet=quiet
        self.client_idle_timeout=client_idle_timeout
        self.modbus_listen=modbus_listen
        self.modbus_port=modbus_port
        self.modbus_backend=modbus_backend
        self.bacnet_listen_port=bacnet_port
        self.bacnet_backend_port=bacnet_backend
        self.enip_port=enip_port
        self.enip_backend=enip_backend
        self.ban_duration=ban_duration
        self.xdp=XDPEnforcer()
        self.ledger=Ledger(ledger_path)
        self.stats={"modbus_total":0,"modbus_allow":0,"modbus_deny":0,
                    "bacnet_total":0,"bacnet_allow":0,"bacnet_deny":0,
                    "enip_total":0,"enip_allow":0,"enip_deny":0}
        self.lock=threading.Lock()

    def start(self):
        status=self.xdp.status()
        mode_str=f"{G}XDP KERNEL MODE{N}" if status["mode"]=="xdp_kernel" else f"{Y}FALLBACK MODE{N}"
        print(f"{C}╔══════════════════════════════════════════════════════════════════╗{N}")
        print(f"{C}║  Aegis Forge — Multi-Protocol DPI Proxy + XDP Enforcement       ║{N}")
        print(f"{C}╠══════════════════════════════════════════════════════════════════╣{N}")
        print(f"{C}║{N}  Modbus TCP:  0.0.0.0:{self.modbus_port} → {self.modbus_backend[0]}:{self.modbus_backend[1]}")
        print(f"{C}║{N}  BACnet/IP:   UDP 0.0.0.0:{self.bacnet_listen_port} → UDP {self.bacnet_backend_port}")
        print(f"{C}║{N}  EtherNet/IP: 0.0.0.0:{self.enip_port} → {self.enip_backend[0]}:{self.enip_backend[1]}")
        print(f"{C}║{N}  Mode: {mode_str}  |  Ban: {self.ban_duration}s  |  Ledger: SHA-256 chained")
        print(f"{C}╚══════════════════════════════════════════════════════════════════╝{N}")
        print()
        # Anchor this session in the ledger: which policy, which ban mode.
        session={"action":"SESSION_START","ban_mode":self.ban_mode,
                 "protocols":sorted(self.protocols),"enforcement":self.xdp.mode}
        if self.policy:
            session.update(policy_source="profile",profile_id=self.policy.profile_id,
                           profile_version=self.policy.profile_version,
                           profile_sha256=self.policy.profile_sha256)
        else:
            session.update(policy_source="built-in")
        self.ledger.write(**session)
        print(f"  Modbus policy: {'profile ' + self.policy.profile_id + ' v' + self.policy.profile_version if self.policy else 'built-in rules'}"
              f"  |  ban mode: {self.ban_mode}")
        if "modbus" in self.protocols:
            threading.Thread(target=self._run_modbus,daemon=True).start()
            print(f"  {G}✓{N} Modbus DPI on TCP {self.modbus_listen}:{self.modbus_port}")
        if "bacnet" in self.protocols:
            threading.Thread(target=self._run_bacnet,daemon=True).start()
            print(f"  {G}✓{N} BACnet DPI on UDP :{self.bacnet_listen_port}")
        if "enip" in self.protocols:
            threading.Thread(target=self._run_enip,daemon=True).start()
            print(f"  {G}✓{N} EtherNet/IP DPI on TCP :{self.enip_port}")
        print(flush=True)
        try:
            while True: time.sleep(1)
        except KeyboardInterrupt:
            self._print_stats()

    # ─── MODBUS ──────────────────────────────────────────────────────
    def _run_modbus(self):
        sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        sock.bind((self.modbus_listen,self.modbus_port)); sock.listen(64)
        while True:
            conn,addr=sock.accept()
            threading.Thread(target=self._handle_modbus,args=(conn,addr),daemon=True).start()

    def _say(self,msg):
        if not self.quiet: print(msg)

    def _modbus_decide(self,src_ip,data):
        """Return (allowed, reason_text, rule, reason_code, boundary, actor, request-or-None)."""
        try:
            req=parse_modbus_request(data)
        except PolicyError as exc:
            return False,f"malformed Modbus frame: {exc}","modbus_malformed","malformed",None,None,None
        if self.policy:
            d=self.policy.decide(src_ip,req)
            text="allowed by profile policy" if d.allow else f"denied: {d.reason}"
            return d.allow,text,d.rule or ("profile_"+d.reason),d.reason,d.boundary,d.actor,req
        start_addr=req.address if req.address is not None else 0
        qty=req.count if req.count is not None else 0
        if req.fc==6: qty=1      # the built-in rules read the value as a quantity otherwise
        allowed,reason,rule=modbus_policy(src_ip,req.unit_id,req.fc,start_addr,qty)
        code="allowed" if allowed else ("unknown_actor" if rule=="modbus_source" else
               "forbidden_function" if rule=="modbus_fc" else "not_authorized")
        return allowed,reason,rule,code,None,None,req

    def _should_ban(self,reason_code):
        if self.ban_mode=="all": return True
        if self.ban_mode=="unknown": return reason_code=="unknown_actor"
        return False

    def _handle_modbus(self,client,addr):
        src_ip=addr[0]; ts=time.strftime("%H:%M:%S")
        if self.xdp.is_banned(src_ip):
            tag=f"{M}XDP_DROP{N}" if self.xdp.xdp_available else f"{R}BAN_DROP{N}"
            self._say(f"  {D}[{ts}]{N} {tag} [MODBUS] {src_ip}"); client.close(); return
        self._say(f"  {D}[{ts}]{N} {C}↓ Modbus{N} from {B}{src_ip}{N}")
        backend=None
        try:
            client.settimeout(self.client_idle_timeout)
            while True:
                data=client.recv(512)
                if not data or len(data)<8: break
                t0=time.perf_counter()
                with self.lock: self.stats["modbus_total"]+=1
                allowed,reason,rule,code,boundary,actor,req=self._modbus_decide(src_ip,data)
                us=int((time.perf_counter()-t0)*1e6); ts=time.strftime("%H:%M:%S")
                fc=data[7]; fc_name=FC_NAMES.get(fc,f"FC_0x{fc:02X}")
                detail=req.summary() if req else {"fc":fc}
                common=dict(src_ip=src_ip,protocol="modbus",func=fc_name,reason=reason,rule=rule,
                            reason_code=code,decision_us=us,enforcement=self.xdp.mode,**detail)
                if actor: common["actor"]=actor
                if boundary: common["boundary"]=boundary
                if allowed:
                    with self.lock: self.stats["modbus_allow"]+=1
                    self._say(f"  {D}[{ts}]{N} {G}✓{N} [MODBUS] {fc_name} unit={detail.get('unit_id')} {D}({us}μs){N}")
                    # Record the decision before acting on it. Every allow is logged:
                    # an audit period that shows only denials reads as "this device
                    # blocks everything", and auditors expect the full record.
                    self.ledger.write(action="ALLOW",verdict="ALLOW",**common)
                    if backend is None:
                        backend=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
                        backend.settimeout(5); backend.connect(self.modbus_backend)
                    backend.send(data); resp=backend.recv(512)
                    if resp:
                        if self.policy and req: self.policy.observe(req,resp)
                        client.send(resp)
                    continue
                with self.lock: self.stats["modbus_deny"]+=1
                self._say(f"  {D}[{ts}]{N} {R}✗{N} [MODBUS] {fc_name} unit={detail.get('unit_id')} {D}({us}μs){N}")
                self._say(f"  {D}         ├─ {reason}{N}")
                if self._should_ban(code):
                    ok,_=self.xdp.ban_ip(src_ip,self.ban_duration)
                    bt=f"{M}XDP BAN{N}" if self.xdp.xdp_available and ok else f"{R}BAN{N}"
                    self._say(f"  {D}         ├─{N} {bt} {src_ip} for {self.ban_duration}s")
                    e=self.ledger.write(action="BAN",verdict="DENY",ban_duration=self.ban_duration,**common)
                    self._say(f"  {D}         └─ Ledger #{e['seq']}: {e['hash'][:16]}...{N}")
                    break
                # Deny without ban: refuse this request with a Modbus exception and keep serving.
                e=self.ledger.write(action="DENY",verdict="DENY",**common)
                self._say(f"  {D}         └─ Ledger #{e['seq']}: {e['hash'][:16]}... (no ban, mode {self.ban_mode}){N}")
                client.send(exception_frame(data,fc,EXCEPTION_FOR.get(code,0x01)))
        except (socket.timeout,ConnectionResetError,BrokenPipeError,OSError): pass
        finally:
            client.close()
            if backend: backend.close()

    # ─── BACNET ──────────────────────────────────────────────────────
    def _run_bacnet(self):
        sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        sock.bind(("0.0.0.0",self.bacnet_listen_port))
        backend=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); backend.settimeout(2)
        while True:
            data,addr=sock.recvfrom(1500); src_ip=addr[0]
            ts=time.strftime("%H:%M:%S")
            if self.xdp.is_banned(src_ip):
                tag=f"{M}XDP_DROP{N}" if self.xdp.xdp_available else f"{R}BAN_DROP{N}"
                print(f"  {D}[{ts}]{N} {tag} [BACnet] {src_ip}"); continue
            # Timer starts AFTER the ban lookup. is_banned() shells out to bpftool,
            # which costs milliseconds — including it made decision_us ~1000x the
            # real DPI+policy cost and contradicted our published latency figures.
            t0=time.perf_counter()
            req=parse_bacnet_ip(data,src_ip,addr[1])
            if not req: continue
            with self.lock: self.stats["bacnet_total"]+=1
            allowed,reason,rule=bacnet_policy(src_ip,req.pdu_type,req.service_choice,
                req.object_type,req.object_instance)
            us=int((time.perf_counter()-t0)*1e6)
            if allowed:
                with self.lock: self.stats["bacnet_allow"]+=1
                rc=G if req.risk=="safe" else Y if req.risk=="discovery" else R
                obj=f" {OBJECT_TYPES.get(req.object_type,'?')}:{req.object_instance}" if req.object_type is not None else ""
                print(f"  {D}[{ts}]{N} {G}✓{N} [BACnet] {req.service_name}{obj} risk={rc}{req.risk}{N} {D}({us}μs){N}")
                backend.sendto(data,("127.0.0.1",self.bacnet_backend_port))
                try:
                    resp,_=backend.recvfrom(1500); sock.sendto(resp,addr)
                except socket.timeout: pass
                self.ledger.write(action="ALLOW",src_ip=src_ip,protocol="bacnet",
                    func=req.service_name,risk=req.risk,verdict="ALLOW",reason=reason,
                    rule=rule,decision_us=us,enforcement=self.xdp.mode)
            else:
                with self.lock: self.stats["bacnet_deny"]+=1
                print(f"  {D}[{ts}]{N} {R}✗{N} [BACnet] {req.service_name} risk={R}{req.risk}{N} {D}({us}μs){N}")
                print(f"  {D}         ├─ {reason}{N}")
                ok,_=self.xdp.ban_ip(src_ip,self.ban_duration)
                bt=f"{M}XDP BAN{N}" if self.xdp.xdp_available and ok else f"{R}BAN{N}"
                print(f"  {D}         ├─{N} {bt} {src_ip} for {self.ban_duration}s")
                e=self.ledger.write(action="BAN",src_ip=src_ip,protocol="bacnet",
                    func=req.service_name,risk=req.risk,verdict="DENY",reason=reason,
                    rule=rule,decision_us=us,ban_duration=self.ban_duration,enforcement=self.xdp.mode)
                print(f"  {D}         └─ Ledger #{e['seq']}: {e['hash'][:16]}...{N}")

    # ─── ETHERNET/IP ─────────────────────────────────────────────────
    def _run_enip(self):
        sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        sock.bind(("0.0.0.0",self.enip_port)); sock.listen(10)
        while True:
            conn,addr=sock.accept()
            threading.Thread(target=self._handle_enip,args=(conn,addr),daemon=True).start()

    def _handle_enip(self,client,addr):
        src_ip=addr[0]; ts=time.strftime("%H:%M:%S")
        if self.xdp.is_banned(src_ip):
            tag=f"{M}XDP_DROP{N}" if self.xdp.xdp_available else f"{R}BAN_DROP{N}"
            print(f"  {D}[{ts}]{N} {tag} [EtherNet/IP] {src_ip}"); client.close(); return
        print(f"  {D}[{ts}]{N} {C}↓ EtherNet/IP{N} from {B}{src_ip}{N}")
        backend=None
        try:
            client.settimeout(10)
            while True:
                data=client.recv(1024)
                if not data or len(data)<24: break
                t0=time.perf_counter()
                req=parse_enip(data,src_ip,addr[1])
                if not req: continue
                with self.lock: self.stats["enip_total"]+=1
                allowed,reason,rule=enip_policy(src_ip,req.enip_command,
                    req.cip_service,req.has_cip,req.tag_name)
                us=int((time.perf_counter()-t0)*1e6); ts=time.strftime("%H:%M:%S")
                label=req.command_name
                if req.has_cip:
                    label=req.cip_service_name
                    if req.tag_name: label+=f" '{req.tag_name}'"
                    elif req.cip_class_name: label+=f" {req.cip_class_name}"
                if allowed:
                    with self.lock: self.stats["enip_allow"]+=1
                    rc=G if req.risk=="safe" else Y if req.risk=="discovery" else R
                    print(f"  {D}[{ts}]{N} {G}✓{N} [EtherNet/IP] {label} risk={rc}{req.risk}{N} {D}({us}μs){N}")
                    if backend is None:
                        backend=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
                        backend.settimeout(5); backend.connect(self.enip_backend)
                    backend.send(data); resp=backend.recv(1024)
                    if resp: client.send(resp)
                    self.ledger.write(action="ALLOW",src_ip=src_ip,protocol="enip",
                        func=label,risk=req.risk,verdict="ALLOW",reason=reason,
                        rule=rule,decision_us=us,enforcement=self.xdp.mode)
                else:
                    with self.lock: self.stats["enip_deny"]+=1
                    print(f"  {D}[{ts}]{N} {R}✗{N} [EtherNet/IP] {label} risk={R}{req.risk}{N} {D}({us}μs){N}")
                    print(f"  {D}         ├─ {reason}{N}")
                    ok,_=self.xdp.ban_ip(src_ip,self.ban_duration)
                    bt=f"{M}XDP BAN{N}" if self.xdp.xdp_available and ok else f"{R}BAN{N}"
                    print(f"  {D}         ├─{N} {bt} {src_ip} for {self.ban_duration}s")
                    e=self.ledger.write(action="BAN",src_ip=src_ip,protocol="enip",
                        func=label,risk=req.risk,verdict="DENY",reason=reason,rule=rule,
                        decision_us=us,ban_duration=self.ban_duration,enforcement=self.xdp.mode)
                    print(f"  {D}         └─ Ledger #{e['seq']}: {e['hash'][:16]}...{N}")
                    break
        except (socket.timeout,ConnectionResetError,BrokenPipeError,OSError): pass
        finally:
            client.close()
            if backend: backend.close()

    def _print_stats(self):
        bans=self.xdp.list_bans()
        print(f"\n  {B}═══ Multi-Protocol Enforcement Summary ═══{N}")
        print(f"  {C}Modbus TCP:{N}   {self.stats['modbus_total']} | {G}{self.stats['modbus_allow']} allow{N} | {R}{self.stats['modbus_deny']} deny{N}")
        print(f"  {C}BACnet/IP:{N}    {self.stats['bacnet_total']} | {G}{self.stats['bacnet_allow']} allow{N} | {R}{self.stats['bacnet_deny']} deny{N}")
        print(f"  {C}EtherNet/IP:{N}  {self.stats['enip_total']} | {G}{self.stats['enip_allow']} allow{N} | {R}{self.stats['enip_deny']} deny{N}")
        print(f"  Active bans: {len(bans)} | Ledger: {self.ledger.seq} entries | Mode: {B}{self.xdp.mode}{N}")


def main():
    p=argparse.ArgumentParser(description="Aegis Multi-Protocol DPI Proxy")
    p.add_argument("--modbus-port",type=int,default=10503)
    p.add_argument("--modbus-backend",default="127.0.0.1:1502")
    p.add_argument("--bacnet-port",type=int,default=47809)
    p.add_argument("--bacnet-backend",type=int,default=47808)
    p.add_argument("--enip-port",type=int,default=44819)
    p.add_argument("--enip-backend",default="127.0.0.1:44818")
    p.add_argument("--ban-duration",type=int,default=30)
    p.add_argument("--ledger",default="aegis_ledger.jsonl",
                   help="Ledger path. Chain resumes if the file exists; "
                        "use a fresh path (or delete it) for a clean audit session.")
    p.add_argument("--policy",
                   help="Compiled assurance-profile policy (policy.json from 'aegis-assurance compile'). "
                        "Replaces the built-in Modbus rules. BACnet and EtherNet/IP are unchanged.")
    p.add_argument("--ban-mode",choices=["all","unknown","none"],default="all",
                   help="all: ban the source on every deny (original behaviour). "
                        "unknown: ban only undeclared sources; others get a Modbus exception. "
                        "none: never ban.")
    p.add_argument("--protocols",default="modbus,bacnet,enip",
                   help="Comma-separated protocols to serve (default: all three)")
    p.add_argument("--modbus-listen",default="0.0.0.0",help="Address the Modbus listener binds to")
    p.add_argument("--client-idle-timeout",type=float,default=10,
                   help="Seconds a client connection may stay idle before it is closed")
    p.add_argument("--quiet",action="store_true",help="No per-request console output")
    a=p.parse_args()
    protocols=[s.strip() for s in a.protocols.split(",") if s.strip()]
    unknown=set(protocols)-{"modbus","bacnet","enip"}
    if unknown: p.error(f"unknown protocols: {', '.join(sorted(unknown))}")
    policy=None
    if a.policy:
        try:
            policy=ProfilePolicy.load(a.policy)
        except (OSError,ValueError,KeyError,PolicyError) as exc:
            p.error(f"cannot load policy {a.policy}: {exc}")
    mb_h,mb_p=a.modbus_backend.split(":")
    en_h,en_p=a.enip_backend.split(":")
    proxy=MultiProtocolProxy(a.modbus_port,(mb_h,int(mb_p)),
        a.bacnet_port,a.bacnet_backend,
        a.enip_port,(en_h,int(en_p)),a.ban_duration,a.ledger,
        policy=policy,ban_mode=a.ban_mode,protocols=protocols,quiet=a.quiet,
        client_idle_timeout=a.client_idle_timeout,modbus_listen=a.modbus_listen)
    proxy.start()

if __name__=="__main__":
    main()
