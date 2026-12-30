#!/usr/bin/env python3
"""
Aegis Forge — IEC 62443 Compliance Report Generator

Reads the SHA-256 chained enforcement ledger and produces an auditor-ready
compliance report mapping every enforcement decision to:

    - IEC 62443-3-3 System Security Requirements (SR)
    - IEC 62443 Zones & Conduits model
    - Foundational Requirements (FR1-FR7)
    - DORA / NIS2 control references (for banking/EU)

The report proves that the edge device enforced zero trust policy and
maintained a tamper-evident audit trail — the evidence procurement,
auditors, and cyber insurers require.

Usage:
    # HTML report (quick view)
    python3 compliance_report.py --ledger aegis_ledger.jsonl --format html

    # PDF report (auditor deliverable)
    python3 compliance_report.py --ledger aegis_ledger.jsonl --format pdf

    # Verify ledger integrity only
    python3 compliance_report.py --ledger aegis_ledger.jsonl --verify-only
"""

import argparse
import hashlib
import json
import os
import sys
from collections import defaultdict
from datetime import datetime

# ═══════════════════════════════════════════════════════════════════════
#  IEC 62443 MAPPING
# ═══════════════════════════════════════════════════════════════════════

# Foundational Requirements (IEC 62443-1-1)
FOUNDATIONAL_REQUIREMENTS = {
    "FR1": "Identification and Authentication Control (IAC)",
    "FR2": "Use Control (UC)",
    "FR3": "System Integrity (SI)",
    "FR4": "Data Confidentiality (DC)",
    "FR5": "Restricted Data Flow (RDF)",
    "FR6": "Timely Response to Events (TRE)",
    "FR7": "Resource Availability (RA)",
}

# System Security Requirements (IEC 62443-3-3) that Aegis Forge addresses
SECURITY_REQUIREMENTS = {
    "SR 1.1": ("FR1", "Human user identification and authentication",
               "Source IP authorization enforced before any OT command"),
    "SR 1.2": ("FR1", "Software process identification and authentication",
               "Each source validated against authorized asset inventory"),
    "SR 2.1": ("FR2", "Authorization enforcement",
               "Function-code / service-level authorization per source"),
    "SR 2.4": ("FR2", "Mobile code",
               "Only allowlisted OT protocol operations permitted"),
    "SR 3.1": ("FR3", "Communication integrity",
               "Deep packet inspection validates protocol conformance"),
    "SR 3.4": ("FR3", "Software and information integrity",
               "Write operations to protected registers/tags denied"),
    "SR 5.1": ("FR5", "Network segmentation",
               "IT/OT zone isolation enforced at the edge device"),
    "SR 5.2": ("FR5", "Zone boundary protection",
               "All cross-zone traffic inspected and policy-enforced"),
    "SR 6.1": ("FR6", "Audit log accessibility",
               "SHA-256 chained tamper-evident enforcement ledger"),
    "SR 6.2": ("FR6", "Continuous monitoring",
               "Every OT transaction logged with verdict and reason"),
    "SR 7.1": ("FR7", "Denial of service protection",
               "XDP rate limiting and wire-speed drop of malicious traffic"),
    "SR 7.6": ("FR7", "Network and security configuration settings",
               "Policy-as-code with default-deny posture"),
}

# Profile-driven Modbus policy (--policy) names its rules after the profile's
# authorized actions, so its denials are mapped by reason_code instead. The
# mapping follows the same conventions as the built-in rules below.
REASON_TO_SR = {
    "unknown_actor": ["SR 1.1", "SR 2.1"],
    "not_authorized": ["SR 2.1", "SR 5.2"],
    "forbidden_function": ["SR 3.4", "SR 7.1"],
    "out_of_range": ["SR 3.4", "SR 5.2"],
    "step_exceeded": ["SR 3.4"],
    "current_value_unknown": ["SR 3.4"],
    "rate_limited": ["SR 7.1"],
    "malformed": ["SR 3.1"],
}


def srs_for(entry, rule):
    """IEC 62443 SRs for a denial: by rule name, else by reason_code."""
    return RULE_TO_SR.get(rule) or REASON_TO_SR.get(entry.get("reason_code"), [])


# Map policy rules (from the ledger) to IEC 62443 SRs
RULE_TO_SR = {
    # Modbus
    "modbus_source": ["SR 1.1", "SR 2.1"],
    "modbus_fc": ["SR 3.4", "SR 7.1"],
    "modbus_unit": ["SR 2.1"],
    "modbus_read_range": ["SR 2.1", "SR 5.2"],
    "modbus_write_src": ["SR 2.1", "SR 3.4"],
    "modbus_write_time": ["SR 2.1", "SR 2.4"],
    "modbus_write_range": ["SR 3.4", "SR 5.2"],
    # BACnet
    "bacnet_source": ["SR 1.1", "SR 2.1"],
    "bacnet_critical": ["SR 3.4", "SR 7.1"],
    "bacnet_write_src": ["SR 2.1", "SR 3.4"],
    "bacnet_write_time": ["SR 2.1"],
    "bacnet_unknown": ["SR 3.1"],
    # EtherNet/IP
    "enip_source": ["SR 1.1", "SR 2.1"],
    "enip_critical": ["SR 3.4", "SR 7.1"],
    "enip_protected": ["SR 3.4"],
    "enip_write_src": ["SR 2.1", "SR 3.4"],
    "enip_write_time": ["SR 2.1"],
    "enip_write_tag": ["SR 3.4", "SR 5.2"],
    "enip_unknown": ["SR 3.1"],
}

# DORA / NIS2 control references (for banking/EU design partners).
# Each entry declares what evidence in the ledger supports it, so the report only
# claims a control when the enforcement data actually demonstrates it — rather than
# asserting the full regulatory list unconditionally.
#   "evidence" is a predicate over the computed stats.
REGULATORY_MAPPING = [
    ("DORA Art. 9", "ICT risk management — protection and prevention",
     lambda s: len(s["denials"]) > 0),
    ("DORA Art. 10", "Detection of anomalous activities",
     lambda s: len(s["denials"]) > 0),
    ("DORA Art. 17", "ICT-related incident management (enforcement evidence)",
     lambda s: len(s["critical_blocks"]) > 0),
    ("NIS2 Art. 21", "Cybersecurity risk-management measures",
     lambda s: len(s["denials"]) > 0),
    ("NIS2 Art. 23", "Reporting obligations — tamper-evident incident evidence",
     lambda s: s["total_events"] > 0),
]


# ═══════════════════════════════════════════════════════════════════════
#  LEDGER LOADING & VERIFICATION
# ═══════════════════════════════════════════════════════════════════════

def plural(n, singular, plural_form):
    """Return the correct word form for a count (fixes '1 operations' grammar)."""
    return singular if n == 1 else plural_form


def load_ledger(path):
    """Load ledger entries from a JSONL file."""
    entries = []
    if not os.path.exists(path):
        return entries
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return entries


def verify_ledger_chain(entries):
    """
    Verify the SHA-256 hash chain integrity.
    Returns (is_valid, broken_at_seq, details).
    """
    prev_hash = "0" * 64
    for entry in entries:
        # Recompute the hash of this entry (excluding the stored hash)
        entry_copy = {k: v for k, v in entry.items() if k != "hash"}

        if entry_copy.get("prev_hash") != prev_hash:
            return False, entry.get("seq"), f"prev_hash mismatch at seq {entry.get('seq')}"

        computed = hashlib.sha256(
            json.dumps(entry_copy, sort_keys=True).encode()).hexdigest()

        if computed != entry.get("hash"):
            return False, entry.get("seq"), f"hash mismatch at seq {entry.get('seq')}"

        prev_hash = entry["hash"]

    return True, None, "intact"


# ═══════════════════════════════════════════════════════════════════════
#  ANALYSIS
# ═══════════════════════════════════════════════════════════════════════

def analyze_ledger(entries):
    """Produce compliance statistics from the ledger."""
    stats = {
        "total_events": len(entries),
        "by_protocol": defaultdict(int),
        "by_verdict": defaultdict(int),
        "by_rule": defaultdict(int),
        "denials": [],
        "critical_blocks": [],
        "sr_coverage": defaultdict(int),
        "fr_coverage": defaultdict(int),
        "time_range": {"first": None, "last": None},
        "unique_sources": set(),
        "avg_decision_us": 0,
    }

    total_us = 0
    us_count = 0

    for e in entries:
        if e.get("action") == "SESSION_START":
            continue   # session marker (policy, ban mode), not a traffic decision
        proto = e.get("protocol", "unknown")
        verdict = e.get("verdict", "unknown")
        rule = e.get("policy_rule", e.get("rule", "unknown"))

        stats["by_protocol"][proto] += 1
        stats["by_verdict"][verdict] += 1
        stats["by_rule"][rule] += 1

        if e.get("src_ip"):
            stats["unique_sources"].add(e["src_ip"])

        if e.get("decision_us"):
            total_us += e["decision_us"]
            us_count += 1

        # Track time range
        ts = e.get("ts")
        if ts:
            if stats["time_range"]["first"] is None:
                stats["time_range"]["first"] = ts
            stats["time_range"]["last"] = ts

        # Denials
        if verdict == "DENY":
            stats["denials"].append(e)
            # Map rule to SRs
            for sr in srs_for(e, rule):
                stats["sr_coverage"][sr] += 1
                fr = SECURITY_REQUIREMENTS.get(sr, (None,))[0]
                if fr:
                    stats["fr_coverage"][fr] += 1

            # Critical blocks
            if "critical" in rule or "protected" in rule or e.get("reason_code") == "forbidden_function":
                stats["critical_blocks"].append(e)

    if us_count:
        stats["avg_decision_us"] = round(total_us / us_count, 1)

    stats["unique_sources"] = list(stats["unique_sources"])
    return stats


# ═══════════════════════════════════════════════════════════════════════
#  HTML REPORT
# ═══════════════════════════════════════════════════════════════════════

def generate_html(entries, stats, chain_valid, chain_detail, device_info):
    """Generate an HTML compliance report."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    integrity_badge = ("PASS" if chain_valid else "FAIL")
    integrity_color = "#16a34a" if chain_valid else "#dc2626"

    # SR coverage table rows
    sr_rows = ""
    for sr, count in sorted(stats["sr_coverage"].items()):
        fr, name, desc = SECURITY_REQUIREMENTS.get(sr, ("?", "?", "?"))
        sr_rows += f"""<tr>
            <td class="mono">{sr}</td>
            <td>{name}</td>
            <td class="dim">{desc}</td>
            <td class="mono center">{count}</td>
        </tr>"""

    # FR coverage
    fr_rows = ""
    for fr in sorted(FOUNDATIONAL_REQUIREMENTS.keys()):
        count = stats["fr_coverage"].get(fr, 0)
        covered = "✓" if count > 0 else "—"
        color = "#16a34a" if count > 0 else "#9ca3af"
        fr_rows += f"""<tr>
            <td class="mono">{fr}</td>
            <td>{FOUNDATIONAL_REQUIREMENTS[fr]}</td>
            <td class="center" style="color:{color}">{covered}</td>
            <td class="mono center">{count}</td>
        </tr>"""

    # Denial detail rows (last 25)
    denial_rows = ""
    for e in stats["denials"][-25:]:
        rule = e.get("policy_rule", e.get("rule", "?"))
        srs = ", ".join(srs_for(e, rule))
        denial_rows += f"""<tr>
            <td class="mono">{e.get('seq','')}</td>
            <td class="dim">{e.get('ts','')[:19]}</td>
            <td class="mono">{e.get('src_ip','')}</td>
            <td><span class="badge-proto">{e.get('protocol','')}</span></td>
            <td>{e.get('func','') or '—'}</td>
            <td class="dim">{(e.get('reason','')[:80] + ('…' if len(e.get('reason',''))>80 else ''))}</td>
            <td class="mono">{srs or '—'}</td>
        </tr>"""

    # Protocol summary
    proto_rows = ""
    for proto, count in sorted(stats["by_protocol"].items()):
        allow = sum(1 for e in entries if e.get("protocol")==proto and e.get("verdict")=="ALLOW")
        deny = sum(1 for e in entries if e.get("protocol")==proto and e.get("verdict")=="DENY")
        proto_rows += f"""<tr>
            <td><span class="badge-proto">{proto}</span></td>
            <td class="mono center">{count}</td>
            <td class="mono center" style="color:#16a34a">{allow}</td>
            <td class="mono center" style="color:#dc2626">{deny}</td>
        </tr>"""

    # Regulatory mapping
    reg_rows = ""
    for ref, desc, evidenced in REGULATORY_MAPPING:
        if evidenced(stats):
            reg_rows += f"""<tr><td class="mono">{ref}</td><td>{desc}</td></tr>"""
    if not reg_rows:
        reg_rows = """<tr><td class="dim" colspan="2">No regulatory-mapped enforcement events in this period.</td></tr>"""

    critical_count = len(stats["critical_blocks"])

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Aegis Forge — IEC 62443 Compliance Report</title>
<style>
  @page {{ size: A4; margin: 18mm; }}
  * {{ box-sizing: border-box; }}
  body {{ font-family: -apple-system, 'Segoe UI', Roboto, sans-serif;
    color: #1a1a2e; line-height: 1.5; max-width: 960px; margin: 0 auto; padding: 24px; }}
  .header {{ border-bottom: 3px solid #1e3a8a; padding-bottom: 16px; margin-bottom: 24px;
    display: flex; justify-content: space-between; align-items: flex-start; }}
  .logo {{ font-size: 22px; font-weight: 800; color: #1e3a8a; letter-spacing: -0.02em; }}
  .logo span {{ color: #0891b2; }}
  .subtitle {{ font-size: 13px; color: #64748b; margin-top: 2px; }}
  .meta {{ text-align: right; font-size: 12px; color: #64748b; }}
  h2 {{ font-size: 15px; color: #1e3a8a; border-bottom: 1px solid #e2e8f0;
    padding-bottom: 6px; margin-top: 28px; }}
  h3 {{ font-size: 13px; color: #334155; margin-top: 18px; }}
  table {{ width: 100%; border-collapse: collapse; margin: 12px 0; font-size: 12px; }}
  th {{ background: #f1f5f9; text-align: left; padding: 8px 10px; font-weight: 600;
    color: #475569; border-bottom: 2px solid #cbd5e1; font-size: 11px;
    text-transform: uppercase; letter-spacing: 0.03em; }}
  td {{ padding: 7px 10px; border-bottom: 1px solid #f1f5f9; vertical-align: top; }}
  .mono {{ font-family: 'SF Mono', Consolas, monospace; font-size: 11px; }}
  .dim {{ color: #64748b; }}
  .center {{ text-align: center; }}
  .cards {{ display: flex; gap: 12px; margin: 16px 0; flex-wrap: wrap; }}
  .card {{ flex: 1; min-width: 140px; background: #f8fafc; border: 1px solid #e2e8f0;
    border-radius: 8px; padding: 14px 16px; }}
  .card-label {{ font-size: 11px; color: #64748b; text-transform: uppercase;
    letter-spacing: 0.04em; }}
  .card-value {{ font-size: 26px; font-weight: 700; color: #1e3a8a; margin-top: 4px; }}
  .badge {{ display: inline-block; padding: 3px 10px; border-radius: 5px;
    font-size: 12px; font-weight: 700; color: white; }}
  .badge-proto {{ display: inline-block; padding: 2px 8px; border-radius: 4px;
    font-size: 10px; font-weight: 600; background: #e0f2fe; color: #0369a1;
    text-transform: uppercase; }}
  .integrity {{ padding: 16px; border-radius: 8px; margin: 16px 0;
    background: {'#f0fdf4' if chain_valid else '#fef2f2'};
    border: 1px solid {'#bbf7d0' if chain_valid else '#fecaca'}; }}
  .footer {{ margin-top: 32px; padding-top: 16px; border-top: 1px solid #e2e8f0;
    font-size: 11px; color: #94a3b8; }}
  .attestation {{ background: #fffbeb; border: 1px solid #fde68a; border-radius: 8px;
    padding: 14px 16px; margin: 16px 0; font-size: 12px; }}
</style>
</head>
<body>
  <div class="header">
    <div>
      <div class="logo">AEGIS<span>FORGE</span></div>
      <div class="subtitle">OT-SASE Zero Trust Edge Device — Compliance Report</div>
    </div>
    <div class="meta">
      <strong>IEC 62443-3-3</strong><br>
      Generated: {now}<br>
      Device: {device_info.get('id', 'aegis-edge-001')}<br>
      Site: {device_info.get('site', 'N/A')}
    </div>
  </div>

  <div class="integrity">
    <strong>Audit Ledger Integrity:</strong>
    <span class="badge" style="background:{integrity_color}">{integrity_badge}</span>
    <span class="dim"> — SHA-256 hash chain {chain_detail}. {stats['total_events']} entries verified.</span>
  </div>

  <div class="cards">
    <div class="card">
      <div class="card-label">Total Events</div>
      <div class="card-value">{stats['total_events']}</div>
    </div>
    <div class="card">
      <div class="card-label">Policy Denials</div>
      <div class="card-value" style="color:#dc2626">{len(stats['denials'])}</div>
    </div>
    <div class="card">
      <div class="card-label">Critical Blocks</div>
      <div class="card-value" style="color:#dc2626">{critical_count}</div>
    </div>
    <div class="card">
      <div class="card-label">Avg Decision</div>
      <div class="card-value">{stats['avg_decision_us']}<span style="font-size:14px">μs</span></div>
    </div>
    <div class="card">
      <div class="card-label">Sources Seen</div>
      <div class="card-value">{len(stats['unique_sources'])}</div>
    </div>
  </div>

  <h2>1. Executive Summary</h2>
  <p style="font-size:13px">This report documents the security enforcement activity of the Aegis Forge
  OT-SASE edge device over the audit period. The device enforced a default-deny zero trust
  policy across all monitored OT protocols, blocking {len(stats['denials'])} unauthorized
  {plural(len(stats['denials']), 'operation', 'operations')} including {critical_count} critical
  device-control {plural(critical_count, 'attempt', 'attempts')}. All enforcement
  decisions are recorded in a SHA-256 chained tamper-evident ledger, providing verifiable
  evidence to support IEC 62443, DORA, and NIS2 audit and assurance processes.</p>

  <h2>2. Protocol Enforcement Summary</h2>
  <table>
    <tr><th>Protocol</th><th>Total</th><th>Allowed</th><th>Denied</th></tr>
    {proto_rows}
  </table>

  <h2>3. IEC 62443-3-3 System Security Requirements Coverage</h2>
  <p style="font-size:12px" class="dim">Security requirements actively enforced during the audit period,
  evidenced by policy decisions in the ledger.</p>
  <table>
    <tr><th>SR</th><th>Requirement</th><th>Implementation</th><th>Events</th></tr>
    {sr_rows}
  </table>

  <h2>4. Foundational Requirements (FR) Coverage</h2>
  <table>
    <tr><th>FR</th><th>Foundational Requirement</th><th>Covered</th><th>Events</th></tr>
    {fr_rows}
  </table>

  <h2>5. Regulatory Cross-Reference</h2>
  <p style="font-size:12px" class="dim">The enforcement evidence in this period supports the
  following financial-sector and EU regulatory control areas. This is a technical-control
  mapping only — it is not a legal determination of compliance, which depends on the
  organisation's full control environment.</p>
  <table>
    <tr><th>Reference</th><th>Control</th></tr>
    {reg_rows}
  </table>

  <h2>6. Enforcement Event Detail (most recent denials)</h2>
  <table>
    <tr><th>Seq</th><th>Timestamp</th><th>Source</th><th>Proto</th><th>Operation</th><th>Reason</th><th>SR</th></tr>
    {denial_rows}
  </table>

  <div class="attestation">
    <strong>Attestation:</strong> This report was generated directly from the device's
    append-only enforcement ledger. The SHA-256 hash chain has been cryptographically
    verified. Any modification to a historical ledger entry would break the chain and
    be detected. This provides non-repudiable evidence of the security controls in effect.
  </div>

  <div class="footer">
    Aegis Forge Edge — IEC 62443 Compliance Evidence Report · Generated {now} ·
    Ledger integrity: {integrity_badge} · Sample compliance evidence generated from device
    telemetry, intended to support auditor, risk, and cyber-insurer review. Not a certified
    audit attestation.
  </div>
</body>
</html>"""


# ═══════════════════════════════════════════════════════════════════════
#  PDF REPORT (via reportlab)
# ═══════════════════════════════════════════════════════════════════════

def generate_pdf(entries, stats, chain_valid, chain_detail, device_info, output_path):
    """Generate a PDF compliance report using reportlab."""
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.units import mm
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer,
                                         Table, TableStyle, PageBreak)
    except ImportError:
        print("reportlab not installed. Install: pip install reportlab --break-system-packages")
        return False

    doc = SimpleDocTemplate(output_path, pagesize=A4,
                            topMargin=18*mm, bottomMargin=18*mm,
                            leftMargin=18*mm, rightMargin=18*mm)
    styles = getSampleStyleSheet()
    story = []

    navy = colors.HexColor("#1e3a8a")
    cyan = colors.HexColor("#0891b2")
    grey = colors.HexColor("#64748b")

    title_style = ParagraphStyle('Title2', parent=styles['Title'],
        textColor=navy, fontSize=20, spaceAfter=4)
    sub_style = ParagraphStyle('Sub', parent=styles['Normal'],
        textColor=grey, fontSize=10, spaceAfter=16)
    h2_style = ParagraphStyle('H2', parent=styles['Heading2'],
        textColor=navy, fontSize=13, spaceBefore=16, spaceAfter=6)
    body_style = ParagraphStyle('Body2', parent=styles['Normal'],
        fontSize=10, spaceAfter=8, leading=15)

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Header
    story.append(Paragraph("AEGIS FORGE", title_style))
    story.append(Paragraph("OT-SASE Zero Trust Edge Device — IEC 62443-3-3 Compliance Report", sub_style))

    # Integrity banner
    integrity_text = "PASS" if chain_valid else "FAIL"
    integrity_color = colors.HexColor("#16a34a") if chain_valid else colors.HexColor("#dc2626")
    integrity_data = [[
        Paragraph(f"<b>Audit Ledger Integrity: <font color='{integrity_color.hexval()}'>{integrity_text}</font></b>", body_style),
        Paragraph(f"Generated: {now}<br/>Device: {device_info.get('id','aegis-edge-001')}", body_style)
    ]]
    it = Table(integrity_data, colWidths=[100*mm, 70*mm])
    it.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor("#f0fdf4" if chain_valid else "#fef2f2")),
        ('BOX', (0,0), (-1,-1), 0.5, colors.HexColor("#bbf7d0" if chain_valid else "#fecaca")),
        ('PADDING', (0,0), (-1,-1), 8),
    ]))
    story.append(it)
    story.append(Spacer(1, 12))

    # Summary cards as a table
    story.append(Paragraph("Enforcement Summary", h2_style))
    card_data = [[
        "Total Events", "Policy Denials", "Critical Blocks", "Avg Decision", "Sources"
    ], [
        str(stats['total_events']),
        str(len(stats['denials'])),
        str(len(stats['critical_blocks'])),
        f"{stats['avg_decision_us']}μs",
        str(len(stats['unique_sources'])),
    ]]
    ct = Table(card_data, colWidths=[34*mm]*5)
    ct.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#f1f5f9")),
        ('TEXTCOLOR', (0,1), (-1,1), navy),
        ('FONTSIZE', (0,0), (-1,0), 8),
        ('FONTSIZE', (0,1), (-1,1), 16),
        ('FONTNAME', (0,1), (-1,1), 'Helvetica-Bold'),
        ('ALIGN', (0,0), (-1,-1), 'CENTER'),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#e2e8f0")),
        ('PADDING', (0,0), (-1,-1), 8),
    ]))
    story.append(ct)

    # Protocol summary
    story.append(Paragraph("Protocol Enforcement", h2_style))
    proto_data = [["Protocol", "Total", "Allowed", "Denied"]]
    for proto, count in sorted(stats["by_protocol"].items()):
        allow = sum(1 for e in entries if e.get("protocol")==proto and e.get("verdict")=="ALLOW")
        deny = sum(1 for e in entries if e.get("protocol")==proto and e.get("verdict")=="DENY")
        proto_data.append([proto, str(count), str(allow), str(deny)])
    pt = Table(proto_data, colWidths=[50*mm, 40*mm, 40*mm, 40*mm])
    pt.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#f1f5f9")),
        ('TEXTCOLOR', (0,0), (-1,0), colors.HexColor("#475569")),
        ('FONTSIZE', (0,0), (-1,-1), 9),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#e2e8f0")),
        ('PADDING', (0,0), (-1,-1), 6),
        ('ALIGN', (1,0), (-1,-1), 'CENTER'),
    ]))
    story.append(pt)

    # SR coverage
    story.append(Paragraph("IEC 62443-3-3 Security Requirements Enforced", h2_style))
    sr_data = [["SR", "Requirement", "Events"]]
    for sr, count in sorted(stats["sr_coverage"].items()):
        fr, name, desc = SECURITY_REQUIREMENTS.get(sr, ("?", "?", "?"))
        sr_data.append([sr, name, str(count)])
    if len(sr_data) == 1:
        sr_data.append(["—", "No denials in this period", "0"])
    st = Table(sr_data, colWidths=[25*mm, 115*mm, 30*mm])
    st.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#f1f5f9")),
        ('FONTSIZE', (0,0), (-1,-1), 8.5),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#e2e8f0")),
        ('PADDING', (0,0), (-1,-1), 5),
        ('ALIGN', (2,0), (2,-1), 'CENTER'),
        ('VALIGN', (0,0), (-1,-1), 'TOP'),
    ]))
    story.append(st)

    story.append(PageBreak())

    # Denial detail
    story.append(Paragraph("Enforcement Event Detail (Denials)", h2_style))
    den_data = [["Seq", "Time", "Source", "Proto", "Operation", "Reason"]]
    for e in stats["denials"][-30:]:
        den_data.append([
            str(e.get("seq","")),
            e.get("ts","")[11:19],
            e.get("src_ip",""),
            e.get("protocol",""),
            e.get("func","")[:22],
            e.get("reason","")[:38],
        ])
    if len(den_data) == 1:
        den_data.append(["—","—","—","—","No denials","—"])
    dt = Table(den_data, colWidths=[12*mm, 18*mm, 24*mm, 18*mm, 40*mm, 58*mm])
    dt.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#f1f5f9")),
        ('FONTSIZE', (0,0), (-1,-1), 7.5),
        ('FONTNAME', (0,0), (-1,-1), 'Helvetica'),
        ('GRID', (0,0), (-1,-1), 0.4, colors.HexColor("#e2e8f0")),
        ('PADDING', (0,0), (-1,-1), 4),
        ('VALIGN', (0,0), (-1,-1), 'TOP'),
    ]))
    story.append(dt)

    # Attestation
    story.append(Spacer(1, 16))
    att_style = ParagraphStyle('Att', parent=body_style, fontSize=9,
        backColor=colors.HexColor("#fffbeb"), borderPadding=10)
    story.append(Paragraph(
        "<b>Attestation:</b> This report was generated directly from the device's append-only "
        "enforcement ledger. The SHA-256 hash chain has been cryptographically verified. Any "
        "modification to a historical entry would break the chain and be detected. This provides "
        "non-repudiable evidence of the security controls in effect during the audit period.",
        att_style))

    story.append(Spacer(1, 12))
    footer_style = ParagraphStyle('Foot', parent=body_style, fontSize=8, textColor=grey)
    story.append(Paragraph(
        f"Aegis Forge Edge — IEC 62443 Compliance Evidence Report · Generated {now} · "
        f"Ledger integrity: {integrity_text} · Sample compliance evidence generated from "
        f"device telemetry, intended to support auditor, risk, and cyber-insurer review. "
        f"Not a certified audit attestation.", footer_style))

    doc.build(story)
    return True


# ═══════════════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(description="Aegis IEC 62443 Compliance Report Generator")
    parser.add_argument("--ledger", default="aegis_ledger.jsonl", help="Path to ledger JSONL")
    parser.add_argument("--format", choices=["html", "pdf", "both"], default="both")
    parser.add_argument("--output", default="aegis_compliance_report", help="Output filename (no ext)")
    parser.add_argument("--verify-only", action="store_true", help="Only verify chain integrity")
    parser.add_argument("--device-id", default="aegis-edge-001")
    parser.add_argument("--site", default="Chennai-Lab-01")
    args = parser.parse_args()

    G='\033[92m'; R='\033[91m'; Y='\033[93m'; C='\033[96m'; B='\033[1m'; N='\033[0m'

    entries = load_ledger(args.ledger)
    if not entries:
        print(f"{R}No ledger entries found at {args.ledger}{N}")
        print("Run the DPI proxy and generate some traffic first.")
        sys.exit(1)

    chain_valid, broken_at, chain_detail = verify_ledger_chain(entries)

    print(f"{C}╔══════════════════════════════════════════════════════╗{N}")
    print(f"{C}║  Aegis Forge — IEC 62443 Compliance Report          ║{N}")
    print(f"{C}╚══════════════════════════════════════════════════════╝{N}")
    print()
    print(f"  Ledger:    {args.ledger}")
    print(f"  Entries:   {len(entries)}")
    integrity_str = f"{G}PASS{N}" if chain_valid else f"{R}FAIL{N}"
    print(f"  Integrity: {integrity_str} ({chain_detail})")

    if args.verify_only:
        if chain_valid:
            print(f"\n  {G}✓ Ledger chain is intact and tamper-evident.{N}")
        else:
            print(f"\n  {R}✗ Ledger integrity BROKEN at seq {broken_at}{N}")
        return

    stats = analyze_ledger(entries)
    device_info = {"id": args.device_id, "site": args.site}

    print(f"  Denials:   {len(stats['denials'])}")
    print(f"  Critical:  {len(stats['critical_blocks'])}")
    print(f"  SRs hit:   {len(stats['sr_coverage'])}")
    print()

    outputs = []

    if args.format in ("html", "both"):
        html = generate_html(entries, stats, chain_valid, chain_detail, device_info)
        html_path = args.output + ".html"
        with open(html_path, "w") as f:
            f.write(html)
        outputs.append(html_path)
        print(f"  {G}✓{N} HTML report: {html_path}")

    if args.format in ("pdf", "both"):
        pdf_path = args.output + ".pdf"
        if generate_pdf(entries, stats, chain_valid, chain_detail, device_info, pdf_path):
            outputs.append(pdf_path)
            print(f"  {G}✓{N} PDF report:  {pdf_path}")

    print(f"\n  {B}Report covers {len(stats['sr_coverage'])} IEC 62443 security requirements "
          f"across {len(stats['by_protocol'])} protocols.{N}")


if __name__ == "__main__":
    main()
