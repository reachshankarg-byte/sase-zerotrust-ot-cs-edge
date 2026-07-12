#!/usr/bin/env bash
# Aegis Forge Edge — Network Zone Setup
#
# Creates network namespace isolation between WAN, OT, and MGMT zones.
# This implements IEC 62443 zones-and-conduits at the OS level.
#
# Zone architecture:
#   wan_zone  — Internet/enterprise IT facing (Port 0)
#   ot_zone   — OT network facing (Port 1)
#   mgmt_zone — Management access (Port 2)
#
# Traffic between zones MUST traverse the aegis gateway process,
# where XDP + DPI + OPA enforce zero trust policies.
#
# Usage: sudo ./scripts/setup-zones.sh [--config /etc/aegis/aegis.yaml]

set -euo pipefail

# ─── Configuration ────────────────────────────────────────────────────
CONFIG_FILE="${1:-/etc/aegis/aegis.yaml}"

# Parse interfaces from config (fallback to defaults)
WAN_IFACE="${AEGIS_WAN_IFACE:-enp1s0}"
OT_IFACE="${AEGIS_OT_IFACE:-enp2s0}"
MGMT_IFACE="${AEGIS_MGMT_IFACE:-enp3s0}"

# Subnet assignments
WAN_SUBNET="10.0.0.0/24"
OT_SUBNET="10.0.2.0/24"
MGMT_SUBNET="10.0.3.0/24"

# Bridge addresses (gateway IP in each zone)
WAN_GW="10.0.0.1"
OT_GW="10.0.2.1"
MGMT_GW="10.0.3.1"

echo "╔══════════════════════════════════════════════════════╗"
echo "║  Aegis Forge — Network Zone Setup                    ║"
echo "║  WAN:  ${WAN_IFACE} → wan_zone                      ║"
echo "║  OT:   ${OT_IFACE} → ot_zone                        ║"
echo "║  MGMT: ${MGMT_IFACE} → mgmt_zone                   ║"
echo "╚══════════════════════════════════════════════════════╝"

# ─── Enable IP Forwarding ────────────────────────────────────────────
echo "[1/6] Enabling IP forwarding..."
sysctl -w net.ipv4.ip_forward=1 > /dev/null
sysctl -w net.ipv6.conf.all.forwarding=0 > /dev/null  # IPv6 disabled for OT

# ─── Create Network Namespaces ────────────────────────────────────────
echo "[2/6] Creating network namespaces..."
for ns in wan_zone ot_zone mgmt_zone; do
    ip netns del "$ns" 2>/dev/null || true
    ip netns add "$ns"
    # Enable loopback in each namespace
    ip netns exec "$ns" ip link set lo up
done

# ─── Move Physical Interfaces to Namespaces ───────────────────────────
echo "[3/6] Assigning interfaces to zones..."

# WAN interface → wan_zone
if ip link show "$WAN_IFACE" &>/dev/null; then
    ip link set "$WAN_IFACE" netns wan_zone
    ip netns exec wan_zone ip link set "$WAN_IFACE" up
    ip netns exec wan_zone ip addr add "${WAN_GW}/24" dev "$WAN_IFACE"
    echo "  ✓ ${WAN_IFACE} → wan_zone (${WAN_GW})"
else
    echo "  ⚠ ${WAN_IFACE} not found, creating veth pair for testing"
    ip link add veth-wan type veth peer name veth-wan-ns
    ip link set veth-wan-ns netns wan_zone
    ip link set veth-wan up
    ip addr add "${WAN_GW}/24" dev veth-wan
    ip netns exec wan_zone ip link set veth-wan-ns up
    ip netns exec wan_zone ip addr add "10.0.0.2/24" dev veth-wan-ns
fi

# OT interface → ot_zone
if ip link show "$OT_IFACE" &>/dev/null; then
    ip link set "$OT_IFACE" netns ot_zone
    ip netns exec ot_zone ip link set "$OT_IFACE" up
    ip netns exec ot_zone ip addr add "${OT_GW}/24" dev "$OT_IFACE"
    echo "  ✓ ${OT_IFACE} → ot_zone (${OT_GW})"
else
    echo "  ⚠ ${OT_IFACE} not found, creating veth pair for testing"
    ip link add veth-ot type veth peer name veth-ot-ns
    ip link set veth-ot-ns netns ot_zone
    ip link set veth-ot up
    ip addr add "${OT_GW}/24" dev veth-ot
    ip netns exec ot_zone ip link set veth-ot-ns up
    ip netns exec ot_zone ip addr add "10.0.2.2/24" dev veth-ot-ns
fi

# MGMT interface → mgmt_zone
if ip link show "$MGMT_IFACE" &>/dev/null; then
    ip link set "$MGMT_IFACE" netns mgmt_zone
    ip netns exec mgmt_zone ip link set "$MGMT_IFACE" up
    ip netns exec mgmt_zone ip addr add "${MGMT_GW}/24" dev "$MGMT_IFACE"
    echo "  ✓ ${MGMT_IFACE} → mgmt_zone (${MGMT_GW})"
else
    echo "  ⚠ ${MGMT_IFACE} not found, skipping (dev mode)"
fi

# ─── Setup nftables Firewall Rules ────────────────────────────────────
echo "[4/6] Configuring zone firewall (nftables)..."

nft flush ruleset 2>/dev/null || true

nft -f - << 'EOF'
table inet aegis_zones {
    chain forward {
        type filter hook forward priority 0; policy drop;

        # Allow established/related connections
        ct state established,related accept

        # WAN → OT: Only via DPI proxy (port 10502 → 502)
        # Direct Modbus from WAN to OT is BLOCKED
        # Traffic must go through the gateway process

        # OT → WAN: Only DNS and NTP (for time sync)
        ip saddr 10.0.2.0/24 ip daddr 10.0.0.0/24 tcp dport { 53 } accept
        ip saddr 10.0.2.0/24 ip daddr 10.0.0.0/24 udp dport { 53, 123 } accept

        # MGMT → Gateway services only
        ip saddr 10.0.3.0/24 tcp dport { 443, 8443, 9090 } accept

        # Log and drop everything else
        log prefix "AEGIS_ZONE_DROP: " counter drop
    }

    chain input {
        type filter hook input priority 0; policy drop;

        # Loopback
        iif lo accept

        # Established
        ct state established,related accept

        # SSH from MGMT zone only
        ip saddr 10.0.3.0/24 tcp dport 22 accept

        # API from MGMT zone
        ip saddr 10.0.3.0/24 tcp dport 8443 accept

        # Dashboard from MGMT zone
        ip saddr 10.0.3.0/24 tcp dport 443 accept

        # Prometheus from MGMT zone
        ip saddr 10.0.3.0/24 tcp dport 9090 accept

        # WireGuard from WAN
        udp dport 51820 accept

        # Modbus DPI proxy (redirected traffic)
        tcp dport 10502 accept

        # ICMP (limited)
        icmp type echo-request limit rate 5/second accept

        counter drop
    }

    chain output {
        type filter hook output priority 0; policy accept;
    }
}
EOF

echo "  ✓ nftables zone firewall active"

# ─── Modbus Redirect (DNAT) ──────────────────────────────────────────
echo "[5/6] Setting up Modbus DPI redirect..."

nft -f - << 'EOF'
table ip aegis_nat {
    chain prerouting {
        type nat hook prerouting priority -100;

        # Redirect Modbus TCP (port 502) to DPI proxy (port 10502)
        tcp dport 502 redirect to :10502
    }
}
EOF

echo "  ✓ Modbus port 502 → DPI proxy 10502"

# ─── Verify ──────────────────────────────────────────────────────────
echo "[6/6] Verifying zone setup..."
echo ""
echo "Network namespaces:"
ip netns list
echo ""
echo "Firewall rules:"
nft list ruleset | head -20
echo "  ... (truncated)"
echo ""
echo "╔══════════════════════════════════════════════════════╗"
echo "║  Zone setup complete.                                ║"
echo "║  Next: ./scripts/setup-wireguard.sh                  ║"
echo "╚══════════════════════════════════════════════════════╝"
