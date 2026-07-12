#!/usr/bin/env bash
# Aegis Forge Edge — XDP Program Loader (Fixed)
set -euo pipefail

CONFIG_FILE="${AEGIS_CONFIG:-configs/aegis.yaml}"

# Robust YAML value extractor (handles comments and quotes)
get_yaml_value() {
    local key="$1"
    grep -E "^[[:space:]]*${key}:" "$CONFIG_FILE" | head -1 | \
        sed 's/#.*//' | \
        cut -d: -f2- | \
        tr -d ' "''\r' | \
        xargs
}

IFACE=$(get_yaml_value "wan_iface")
OT_IFACE=$(get_yaml_value "ot_iface")
MODE="${AEGIS_XDP_MODE:-native}"

XDP_OBJ="./build/aegis_xdp.o"
TC_OBJ="./build/tc_classify.o"

echo "[XDP] Loading Aegis datapath programs..."
echo "  WAN Interface : $IFACE"
echo "  OT Interface  : $OT_IFACE"
echo "  Mode          : $MODE"

if [ -z "$IFACE" ]; then
    echo "  ✗ Could not read wan_iface from $CONFIG_FILE"
    echo "  Please check your configs/aegis.yaml"
    exit 1
fi

# Detach any existing XDP program
ip link set dev "$IFACE" xdp off 2>/dev/null || true

if [ ! -f "$XDP_OBJ" ]; then
    echo "  ✗ XDP object not found: $XDP_OBJ"
    echo "  Run 'make bpf' first."
    exit 1
fi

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
if [ -f "$TC_OBJ" ] && [ -n "$OT_IFACE" ]; then
    echo "  Loading TC-BPF classifier on $OT_IFACE..."
    tc qdisc del dev "$OT_IFACE" clsact 2>/dev/null || true
    tc qdisc add dev "$OT_IFACE" clsact
    tc filter add dev "$OT_IFACE" ingress bpf da obj "$TC_OBJ" sec tc
    echo "  ✓ TC-BPF attached to $OT_IFACE (ingress)"
fi

echo ""
echo "  Verify with: bpftool prog list | grep -E 'aegis|tc_classify'"
echo "  Monitor with: bpftool map dump name metrics_map"
