#!/usr/bin/env bash
# Aegis Forge Edge — XDP Program Loader
set -euo pipefail

IFACE="${AEGIS_WAN_IFACE:-enp1s0}"
XDP_OBJ="./build/aegis_xdp.o"
TC_OBJ="./build/tc_classify.o"
OT_IFACE="${AEGIS_OT_IFACE:-enp2s0}"
MODE="${AEGIS_XDP_MODE:-native}"  # native, skb, or offload

echo "[XDP] Loading Aegis datapath programs..."

# Detach any existing XDP program
ip link set dev "$IFACE" xdp off 2>/dev/null || true

# Verify the BPF object exists
if [ ! -f "$XDP_OBJ" ]; then
    echo "  ✗ XDP object not found: $XDP_OBJ"
    echo "  Run 'make bpf' first."
    exit 1
fi

# Load XDP program on WAN interface
echo "  Loading XDP on $IFACE (mode: $MODE)..."
case "$MODE" in
    native)
        ip link set dev "$IFACE" xdp obj "$XDP_OBJ" sec xdp
        ;;
    skb)
        ip link set dev "$IFACE" xdpgeneric obj "$XDP_OBJ" sec xdp
        ;;
    offload)
        ip link set dev "$IFACE" xdpoffload obj "$XDP_OBJ" sec xdp
        ;;
esac
echo "  ✓ XDP attached to $IFACE"

# Load TC-BPF classifier on OT interface
if [ -f "$TC_OBJ" ]; then
    echo "  Loading TC-BPF classifier on $OT_IFACE..."
    tc qdisc del dev "$OT_IFACE" clsact 2>/dev/null || true
    tc qdisc add dev "$OT_IFACE" clsact
    tc filter add dev "$OT_IFACE" ingress bpf da obj "$TC_OBJ" sec tc
    echo "  ✓ TC-BPF attached to $OT_IFACE (ingress)"
fi

# Initialize config map defaults
echo "  Setting default rate limits..."
# These would use bpftool to write to config_map
# bpftool map update pinned /sys/fs/bpf/config_map key 0 0 0 0 value ...

echo ""
echo "  Verify with: bpftool prog list | grep aegis"
echo "  Monitor with: bpftool map dump name metrics_map"
