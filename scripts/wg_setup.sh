#!/usr/bin/env bash
# Aegis Forge Edge — WireGuard SASE Tunnel Setup
#
# Sets up an encrypted WireGuard tunnel between the edge device and a
# cloud VPS (simulating a SASE PoP). This completes the SASE architecture:
#
#   [OT Network] ←→ [Aegis Edge Device] ←─WireGuard─→ [Cloud VPS / SASE PoP]
#                         10.10.10.1          wg0            <VPS_IP>
#                                          10.100.0.2      10.100.0.1
#
# Usage:
#   # First time: generate keys and create config
#   sudo ./scripts/wg_setup.sh init
#
#   # After configuring peer (VPS public key + endpoint):
#   sudo ./scripts/wg_setup.sh up
#
#   # Tear down:
#   sudo ./scripts/wg_setup.sh down
#
#   # Show status:
#   sudo ./scripts/wg_setup.sh status
#
# VPS Setup (run on your DigitalOcean/Hetzner VPS first):
#   See the instructions printed by 'init' command.

set -euo pipefail

G='\033[92m'; R='\033[91m'; Y='\033[93m'; C='\033[96m'
B='\033[1m'; D='\033[2m'; N='\033[0m'

WG_DIR="/etc/aegis/wireguard"
WG_IFACE="wg0"
EDGE_WG_IP="10.100.0.2/24"
VPS_WG_IP="10.100.0.1/24"
LISTEN_PORT=51820

CMD="${1:-status}"

case "$CMD" in
# ─── INIT: Generate keys and print setup instructions ────────────────
init)
    echo -e "${C}╔══════════════════════════════════════════════════════╗${N}"
    echo -e "${C}║  Aegis Forge — WireGuard SASE Tunnel Init           ║${N}"
    echo -e "${C}╚══════════════════════════════════════════════════════╝${N}"
    echo ""

    # Check wireguard is installed
    if ! command -v wg &>/dev/null; then
        echo -e "  ${R}✗ WireGuard not found${N}"
        echo "    Install: sudo apt install wireguard wireguard-tools"
        exit 1
    fi
    echo -e "  ${G}✓${N} WireGuard installed"

    # Create config directory
    mkdir -p "$WG_DIR"
    chmod 700 "$WG_DIR"

    # Generate edge device keys
    if [ ! -f "$WG_DIR/edge-private.key" ]; then
        wg genkey > "$WG_DIR/edge-private.key"
        chmod 600 "$WG_DIR/edge-private.key"
        cat "$WG_DIR/edge-private.key" | wg pubkey > "$WG_DIR/edge-public.key"
        echo -e "  ${G}✓${N} Edge device keys generated"
    else
        echo -e "  ${Y}⚠${N} Edge keys already exist (skipping)"
    fi

    EDGE_PUBKEY=$(cat "$WG_DIR/edge-public.key")
    EDGE_PRIVKEY=$(cat "$WG_DIR/edge-private.key")

    echo ""
    echo -e "  ${B}Edge Device Public Key:${N}"
    echo -e "  ${C}$EDGE_PUBKEY${N}"
    echo ""

    # Print VPS setup instructions
    echo -e "${B}═══════════════════════════════════════════════════════════${N}"
    echo -e "${B}  VPS SETUP INSTRUCTIONS${N}"
    echo -e "${B}  Run these commands on your cloud VPS:${N}"
    echo -e "${B}═══════════════════════════════════════════════════════════${N}"
    echo ""
    echo -e "  ${D}# 1. Install WireGuard on the VPS${N}"
    echo "  sudo apt update && sudo apt install -y wireguard"
    echo ""
    echo -e "  ${D}# 2. Generate VPS keys${N}"
    echo "  wg genkey | sudo tee /etc/wireguard/vps-private.key | wg pubkey | sudo tee /etc/wireguard/vps-public.key"
    echo "  sudo chmod 600 /etc/wireguard/vps-private.key"
    echo ""
    echo -e "  ${D}# 3. Create VPS WireGuard config${N}"
    echo "  sudo cat > /etc/wireguard/wg0.conf << 'EOF'"
    echo "  [Interface]"
    echo "  Address = $VPS_WG_IP"
    echo "  ListenPort = $LISTEN_PORT"
    echo "  PrivateKey = <VPS_PRIVATE_KEY>"
    echo "  PostUp = iptables -A FORWARD -i wg0 -j ACCEPT; iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE"
    echo "  PostDown = iptables -D FORWARD -i wg0 -j ACCEPT; iptables -t nat -D POSTROUTING -o eth0 -j MASQUERADE"
    echo ""
    echo "  [Peer]"
    echo "  # Aegis Edge Device"
    echo "  PublicKey = $EDGE_PUBKEY"
    echo "  AllowedIPs = ${EDGE_WG_IP%/*}/32"
    echo "  EOF"
    echo ""
    echo -e "  ${D}# 4. Start WireGuard on the VPS${N}"
    echo "  sudo systemctl enable --now wg-quick@wg0"
    echo ""
    echo -e "  ${D}# 5. Copy the VPS public key — you'll need it below${N}"
    echo "  cat /etc/wireguard/vps-public.key"
    echo ""
    echo -e "${B}═══════════════════════════════════════════════════════════${N}"
    echo ""
    echo -e "  ${B}After VPS setup, create the edge config:${N}"
    echo ""
    echo "  sudo cat > $WG_DIR/wg0.conf << 'EOF'"
    echo "  [Interface]"
    echo "  Address = $EDGE_WG_IP"
    echo "  PrivateKey = $EDGE_PRIVKEY"
    echo ""
    echo "  [Peer]"
    echo "  PublicKey = <VPS_PUBLIC_KEY>"
    echo "  Endpoint = <VPS_PUBLIC_IP>:$LISTEN_PORT"
    echo "  AllowedIPs = $VPS_WG_IP, 10.100.0.0/24"
    echo "  PersistentKeepalive = 25"
    echo "  EOF"
    echo ""
    echo -e "  Then run: ${G}sudo ./scripts/wg_setup.sh up${N}"
    ;;

# ─── UP: Bring the tunnel up ─────────────────────────────────────────
up)
    echo -e "${C}[WireGuard] Bringing tunnel up...${N}"

    if [ ! -f "$WG_DIR/wg0.conf" ]; then
        echo -e "  ${R}✗ Config not found: $WG_DIR/wg0.conf${N}"
        echo "    Run: sudo ./scripts/wg_setup.sh init"
        exit 1
    fi

    # Remove existing interface
    ip link del "$WG_IFACE" 2>/dev/null || true

    # Create WireGuard interface
    ip link add "$WG_IFACE" type wireguard
    wg setconf "$WG_IFACE" <(grep -v "^Address" "$WG_DIR/wg0.conf" | grep -v "^\[Interface\]" | grep -v "^$")

    # Set address
    ADDR=$(grep "^Address" "$WG_DIR/wg0.conf" | awk -F'= ' '{print $2}' | tr -d ' ')
    ip addr add "$ADDR" dev "$WG_IFACE"
    ip link set "$WG_IFACE" up

    # Add route for overlay network
    ip route add 10.100.0.0/24 dev "$WG_IFACE" 2>/dev/null || true

    echo -e "  ${G}✓${N} WireGuard tunnel up"
    echo -e "  Interface: $WG_IFACE"
    echo -e "  Address:   $ADDR"
    echo ""
    wg show "$WG_IFACE"
    echo ""

    # Test connectivity
    PEER_IP="${VPS_WG_IP%/*}"
    echo -e "  Testing tunnel to $PEER_IP..."
    if ping -c 2 -W 3 "$PEER_IP" &>/dev/null; then
        echo -e "  ${G}✓ Tunnel active — VPS reachable${N}"
    else
        echo -e "  ${Y}⚠ VPS not reachable yet — check VPS config and firewall${N}"
    fi
    ;;

# ─── DOWN: Tear down the tunnel ──────────────────────────────────────
down)
    echo -e "${C}[WireGuard] Tearing down tunnel...${N}"
    ip link del "$WG_IFACE" 2>/dev/null || true
    echo -e "  ${G}✓${N} Tunnel down"
    ;;

# ─── STATUS: Show tunnel status ──────────────────────────────────────
status)
    echo -e "${C}[WireGuard] Tunnel Status${N}"
    echo ""
    if ip link show "$WG_IFACE" &>/dev/null; then
        echo -e "  ${G}◉ Tunnel UP${N}"
        echo ""
        wg show "$WG_IFACE"
        echo ""
        ip addr show "$WG_IFACE" | grep "inet "
    else
        echo -e "  ${Y}○ Tunnel DOWN${N}"
        echo "    Start with: sudo ./scripts/wg_setup.sh up"
    fi
    ;;

*)
    echo "Usage: $0 {init|up|down|status}"
    exit 1
    ;;
esac
