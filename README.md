# Aegis Forge Edge — MVP 1.0

**OT-SASE Zero Trust Edge Device**

A kernel-enforced security gateway that sits at the IT/OT boundary, combining
SASE tunnel termination, OT protocol deep packet inspection, and zero trust
policy enforcement in a single appliance.

## What MVP 1.0 Does

```
INTERNET/IT ──► [WAN port] ──► XDP ENFORCE ──► MODBUS DPI ──► [OT port] ──► PLCs/HMIs
                                    │                │
                                    ▼                ▼
                               OPA Policy      SHA-256 Ledger
                                    │                │
                                    ▼                ▼
                              Ban/Throttle     Audit Trail
```

### Included in MVP 1.0

- **XDP/eBPF datapath** — Wire-speed packet filtering, rate limiting, ban list
- **Network zone isolation** — WAN, OT, and MGMT in separate network namespaces
- **Modbus TCP DPI** — Function code inspection, register range enforcement,
  read/write policy per source IP
- **OPA policy engine** — Rego-based decisions for OT traffic authorization
- **WireGuard SASE tunnel** — Encrypted overlay to cloud/site-to-site
- **Enforcement reflex arc** — OPA verdict → XDP ban map + cgroup throttle
- **SHA-256 append-only ledger** — Tamper-evident audit log of all decisions
- **REST API** — Policy CRUD, metrics, device status
- **Web dashboard** — Real-time enforcement visibility (React)
- **Systemd services** — Production-ready process management

### NOT in MVP 1.0 (Roadmap)

- EtherNet/IP CIP, OPC UA, DNP3 parsers (v1.1–v2.0)
- SPIFFE/SPIRE workload identity (v1.1)
- step-ca PKI (v1.1)
- ML-based anomaly detection (v2.0)
- Fleet management / multi-site (v2.0)
- IEC 62443 compliance report generation (v1.2)

## Hardware Requirements

| Component | Minimum | Recommended |
|-----------|---------|-------------|
| CPU | x86_64 with AES-NI | Intel N100 (Protectli VP2430) |
| RAM | 4GB | 16GB |
| NICs | 2x Intel (igc/i40e/ice) | 4x Intel i226-V 2.5GbE |
| Storage | 32GB | 256GB NVMe |
| Kernel | 6.1+ | 6.6 LTS |

ARM support (BPI-R4 / MT7988A) is planned for v1.1.

## Quick Start

```bash
# 1. Clone and build
git clone https://github.com/aegisforge/edge.git
cd edge
make all

# 2. Configure (edit for your environment)
cp configs/aegis.yaml.example configs/aegis.yaml
vim configs/aegis.yaml

# 3. Set up network zones
sudo ./scripts/setup-zones.sh

# 4. Set up WireGuard tunnel
sudo ./scripts/setup-wireguard.sh

# 5. Load XDP program
sudo ./scripts/load-xdp.sh

# 6. Start all services
sudo systemctl start aegis-gateway
sudo systemctl start aegis-ledger
sudo systemctl start aegis-dashboard
```

## Architecture

See `docs/architecture.md` for the full design document.

## Project Structure

```
aegis-mvp/
├── bpf/                    # eBPF/XDP C programs
│   ├── aegis_xdp.c         # Main XDP datapath (rate limit, ban, proto filter)
│   ├── tc_classify.c        # TC-BPF OT protocol classifier
│   └── common.h             # Shared BPF map definitions
├── cmd/
│   ├── gateway/             # Main gateway binary
│   ├── ledger/              # Ledger service binary
│   └── dashboard/           # Dashboard API server
├── internal/
│   ├── xdp/                 # XDP map management (Go ↔ kernel)
│   ├── dpi/                 # Deep packet inspection engine
│   ├── enforce/             # Enforcement reflex arc
│   ├── identity/            # Identity provider interface
│   ├── config/              # Configuration loading
│   └── api/                 # REST API handlers
├── pkg/
│   ├── modbus/              # Modbus TCP protocol parser
│   └── opaengine/           # OPA integration wrapper
├── policies/                # OPA Rego policies
├── scripts/                 # Setup and operational scripts
├── configs/                 # Configuration files
├── web/                     # React dashboard
├── systemd/                 # Service unit files
├── Makefile
└── go.mod
```

## License

Proprietary — Aegis Forge Pvt Ltd. All rights reserved.
