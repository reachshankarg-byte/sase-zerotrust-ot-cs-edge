#!/usr/bin/env bash
# Aegis Forge Edge — WireGuard SASE Tunnel Setup
set -euo pipefail

echo "[WireGuard] Setting up SASE tunnel..."

KEY_DIR="/etc/aegis"
mkdir -p "$KEY_DIR"

# Generate keys if they don't exist
if [ ! -f "$KEY_DIR/wg-private.key" ]; then
    echo "  Generating WireGuard keypair..."
    wg genkey | tee "$KEY_DIR/wg-private.key" | wg pubkey > "$KEY_DIR/wg-public.key"
    chmod 600 "$KEY_DIR/wg-private.key"
    echo "  ✓ Keys generated"
    echo "  Public key (share with SASE PoP):"
    echo "    $(cat $KEY_DIR/wg-public.key)"
fi

PRIVATE_KEY=$(cat "$KEY_DIR/wg-private.key")

# Create WireGuard interface
ip link del wg0 2>/dev/null || true
ip link add wg0 type wireguard

# Configure
wg set wg0 \
    listen-port 51820 \
    private-key "$KEY_DIR/wg-private.key"

# Set IP address (from config)
ip addr add 10.100.0.2/24 dev wg0
ip link set wg0 up

# Add route for SASE overlay network
ip route add 10.100.0.0/24 dev wg0 2>/dev/null || true

echo "  ✓ WireGuard tunnel wg0 active"
echo "  ✓ Overlay address: 10.100.0.2/24"
echo ""
echo "  To add a peer (SASE PoP or site-to-site):"
echo "    wg set wg0 peer <PUBLIC_KEY> endpoint <IP>:51820 \\"
echo "      allowed-ips 10.100.0.0/24 persistent-keepalive 25"
