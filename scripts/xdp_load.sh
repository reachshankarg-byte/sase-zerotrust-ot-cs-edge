#!/usr/bin/env bash
# Aegis Forge Edge — XDP Loader
#
# Compiles the XDP program, loads it on the WAN interface in native mode,
# and pins all BPF maps to /sys/fs/bpf/aegis/ so the DPI proxy can
# read/write them from userspace.
#
# Prerequisites:
#   apt install clang llvm libbpf-dev linux-tools-common linux-tools-$(uname -r)
#
# Usage:
#   sudo ./scripts/xdp_load.sh                    # auto-detect interface
#   sudo ./scripts/xdp_load.sh enp1s0f0np0         # specify interface
#   sudo ./scripts/xdp_load.sh enp1s0f0np0 skb     # use generic/skb mode

set -euo pipefail

G='\033[92m'; R='\033[91m'; Y='\033[93m'; C='\033[96m'
B='\033[1m'; D='\033[2m'; N='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
BPF_SRC="$PROJECT_DIR/bpf/aegis_xdp.c"
BPF_OBJ="$PROJECT_DIR/build/aegis_xdp.o"
PIN_DIR="/sys/fs/bpf/aegis"

# Interface and mode from args or defaults
IFACE="${1:-}"
MODE="${2:-native}"  # native, skb, or offload

echo -e "${C}"
echo "╔══════════════════════════════════════════════════════════════╗"
echo "║  Aegis Forge — XDP Loader                                    ║"
echo "╚══════════════════════════════════════════════════════════════╝"
echo -e "${N}"

# ─── Check prerequisites ─────────────────────────────────────────────
echo -e "${B}[1/7] Checking prerequisites...${N}"

for tool in clang bpftool ip; do
    if ! command -v $tool &>/dev/null; then
        echo -e "  ${R}✗ $tool not found${N}"
        case $tool in
            clang)   echo "    Install: sudo apt install clang llvm" ;;
            bpftool) echo "    Install: sudo apt install linux-tools-common linux-tools-\$(uname -r)" ;;
            ip)      echo "    Install: sudo apt install iproute2" ;;
        esac
        exit 1
    fi
    echo -e "  ${G}✓${N} $tool $(command -v $tool)"
done

# Check kernel BPF support
if [ ! -d "/sys/fs/bpf" ]; then
    echo -e "  ${Y}Mounting BPF filesystem...${N}"
    mount -t bpf bpf /sys/fs/bpf
fi
echo -e "  ${G}✓${N} BPF filesystem mounted"

# Check libbpf headers
if [ ! -f "/usr/include/bpf/bpf_helpers.h" ]; then
    echo -e "  ${R}✗ libbpf headers not found${N}"
    echo "    Install: sudo apt install libbpf-dev"
    exit 1
fi
echo -e "  ${G}✓${N} libbpf headers found"

# ─── Auto-detect interface ───────────────────────────────────────────
echo -e "\n${B}[2/7] Detecting network interface...${N}"

if [ -z "$IFACE" ]; then
    # Try to find an Intel NIC with XDP support
    for candidate in enp1s0f0np0 enp1s0f0 enp1s0 enp2s0 eth0; do
        if ip link show "$candidate" &>/dev/null; then
            DRIVER=$(ethtool -i "$candidate" 2>/dev/null | grep driver | awk '{print $2}')
            if [[ "$DRIVER" =~ ^(i40e|ice|igc|ixgbe|igb|mlx5)$ ]]; then
                IFACE="$candidate"
                echo -e "  ${G}✓${N} Found $IFACE (driver: $DRIVER) — XDP native supported"
                break
            fi
        fi
    done

    if [ -z "$IFACE" ]; then
        # Fallback: first non-loopback interface, use skb mode
        IFACE=$(ip -o link show | grep -v "lo:" | head -1 | awk -F': ' '{print $2}')
        MODE="skb"
        echo -e "  ${Y}⚠${N} No XDP-native NIC found. Using $IFACE in SKB (generic) mode"
        echo -e "    ${D}For native mode, use an Intel i40e/igc/ice NIC${N}"
    fi
fi

echo -e "  Interface: ${B}$IFACE${N}"
echo -e "  XDP mode:  ${B}$MODE${N}"

# Get driver info
DRIVER=$(ethtool -i "$IFACE" 2>/dev/null | grep driver | awk '{print $2}' || echo "unknown")
echo -e "  Driver:    ${B}$DRIVER${N}"

# ─── Compile BPF program ─────────────────────────────────────────────
echo -e "\n${B}[3/7] Compiling XDP program...${N}"

mkdir -p "$PROJECT_DIR/build"

# Detect architecture
ARCH=$(uname -m)
case "$ARCH" in
    x86_64)  TARGET_ARCH="x86" ;;
    aarch64) TARGET_ARCH="arm64" ;;
    *)       TARGET_ARCH="$ARCH" ;;
esac

clang -O2 -g \
    -target bpf \
    -D__TARGET_ARCH_${TARGET_ARCH} \
    -I/usr/include/bpf \
    -I"$PROJECT_DIR/bpf" \
    -c "$BPF_SRC" \
    -o "$BPF_OBJ"

echo -e "  ${G}✓${N} Compiled: $BPF_OBJ"
echo -e "  ${D}$(ls -lh "$BPF_OBJ" | awk '{print $5}') — $(file "$BPF_OBJ" | cut -d: -f2)${N}"

# Verify BPF object
echo -e "\n${B}[4/7] Verifying BPF object...${N}"
MAPS=$(bpftool btf dump file "$BPF_OBJ" 2>/dev/null | grep -c "BPF_MAP_TYPE" || true)
echo -e "  ${G}✓${N} Maps defined: $MAPS"

# List sections
SECTIONS=$(llvm-objdump -h "$BPF_OBJ" 2>/dev/null | grep "xdp\|\.maps" | awk '{print $2}' || true)
for sec in $SECTIONS; do
    echo -e "  ${G}✓${N} Section: $sec"
done

# ─── Detach any existing XDP program ─────────────────────────────────
echo -e "\n${B}[5/7] Loading XDP program...${N}"

# Remove existing XDP
ip link set dev "$IFACE" xdp off 2>/dev/null || true
ip link set dev "$IFACE" xdpgeneric off 2>/dev/null || true
echo -e "  ${D}Detached any existing XDP program${N}"

# Remove stale pinned maps so old rate buckets / bans don't persist
# across reloads (poisoned buckets initialized before config was set
# would otherwise keep dropping traffic forever).
if [ -d "$PIN_DIR" ]; then
    rm -f "$PIN_DIR"/rate_map "$PIN_DIR"/ban_map "$PIN_DIR"/config_map \
          "$PIN_DIR"/metrics_map "$PIN_DIR"/events 2>/dev/null || true
    echo -e "  ${D}Cleared stale pinned maps${N}"
fi

# ─── Load XDP and pin maps ───────────────────────────────────────────

# Create pin directory
rm -rf "$PIN_DIR"
mkdir -p "$PIN_DIR"

# Load using bpftool (supports map pinning)
echo -e "  Loading with bpftool (mode: $MODE)..."

# Method: Use ip link to load XDP, then pin maps from the loaded program
case "$MODE" in
    native)
        ip link set dev "$IFACE" xdp obj "$BPF_OBJ" sec xdp 2>&1 || {
            echo -e "  ${Y}⚠ Native mode failed, falling back to SKB mode${N}"
            MODE="skb"
            ip link set dev "$IFACE" xdpgeneric obj "$BPF_OBJ" sec xdp
        }
        ;;
    skb)
        ip link set dev "$IFACE" xdpgeneric obj "$BPF_OBJ" sec xdp
        ;;
    offload)
        ip link set dev "$IFACE" xdpoffload obj "$BPF_OBJ" sec xdp
        ;;
esac

echo -e "  ${G}✓${N} XDP program loaded on $IFACE (mode: $MODE)"

# ─── Pin maps ────────────────────────────────────────────────────────
echo -e "\n${B}[6/7] Pinning BPF maps...${N}"

# Get program ID
PROG_ID=$(bpftool net show dev "$IFACE" -j 2>/dev/null | python3 -c "
import json, sys
data = json.load(sys.stdin)
for item in data:
    if 'xdp' in item:
        print(item['xdp']['id'])
        break
" 2>/dev/null || bpftool prog show -j | python3 -c "
import json, sys
progs = json.load(sys.stdin)
for p in progs:
    if p.get('name') == 'aegis_xdp_main':
        print(p['id'])
        break
" 2>/dev/null || echo "")

if [ -z "$PROG_ID" ]; then
    echo -e "  ${Y}⚠ Could not find program ID, trying alternative method...${N}"
    PROG_ID=$(bpftool prog list 2>/dev/null | grep "aegis_xdp" | head -1 | awk -F: '{print $1}')
fi

if [ -n "$PROG_ID" ]; then
    echo -e "  Program ID: $PROG_ID"

    # Get map IDs from the program
    MAP_IDS=$(bpftool prog show id "$PROG_ID" -j 2>/dev/null | python3 -c "
import json, sys
data = json.load(sys.stdin)
for mid in data.get('map_ids', []):
    print(mid)
" 2>/dev/null || echo "")

    for MAP_ID in $MAP_IDS; do
        MAP_NAME=$(bpftool map show id "$MAP_ID" -j 2>/dev/null | python3 -c "
import json, sys
print(json.load(sys.stdin).get('name', 'unknown'))
" 2>/dev/null || echo "map_$MAP_ID")

        PIN_PATH="$PIN_DIR/$MAP_NAME"
        bpftool map pin id "$MAP_ID" "$PIN_PATH" 2>/dev/null && \
            echo -e "  ${G}✓${N} Pinned: $MAP_NAME → $PIN_PATH" || \
            echo -e "  ${Y}⚠${N} Could not pin: $MAP_NAME (id=$MAP_ID)"
    done
else
    echo -e "  ${Y}⚠ Could not determine program ID — maps not pinned${N}"
    echo -e "    ${D}The DPI proxy will fall back to in-memory mode${N}"
fi

# ─── Verify ──────────────────────────────────────────────────────────
echo -e "\n${B}[7/7] Verification...${N}"

# Check XDP is attached
XDP_INFO=$(ip link show dev "$IFACE" | grep -i xdp || true)
if [ -n "$XDP_INFO" ]; then
    echo -e "  ${G}✓${N} XDP attached: $XDP_INFO"
else
    echo -e "  ${R}✗${N} XDP not showing on interface"
fi

# Check pinned maps
echo -e "\n  Pinned maps in $PIN_DIR:"
if ls "$PIN_DIR"/* &>/dev/null; then
    for f in "$PIN_DIR"/*; do
        MAP_NAME=$(basename "$f")
        echo -e "  ${G}✓${N} $MAP_NAME"
    done
else
    echo -e "  ${Y}(none)${N}"
fi

# ─── Initialize config_map (CRITICAL — prevents rate-limiter false drops) ──
echo -e "\n${B}Initializing config_map defaults...${N}"

# Key 0 = default rate (packets/sec). 10000 = 0x2710 little-endian
bpftool map update pinned "$PIN_DIR/config_map" \
    key 0x00 0x00 0x00 0x00 \
    value 0x10 0x27 0x00 0x00 0x00 0x00 0x00 0x00 2>/dev/null && \
    echo -e "  ${G}✓${N} default_rate = 10000 pps" || \
    echo -e "  ${Y}⚠${N} could not set rate"

# Key 1 = default burst. 20000 = 0x4E20 little-endian
bpftool map update pinned "$PIN_DIR/config_map" \
    key 0x01 0x00 0x00 0x00 \
    value 0x20 0x4e 0x00 0x00 0x00 0x00 0x00 0x00 2>/dev/null && \
    echo -e "  ${G}✓${N} default_burst = 20000" || \
    echo -e "  ${Y}⚠${N} could not set burst"

# Key 2 = enforce mode (1 = enforce, 0 = monitor)
bpftool map update pinned "$PIN_DIR/config_map" \
    key 0x02 0x00 0x00 0x00 \
    value 0x01 0x00 0x00 0x00 0x00 0x00 0x00 0x00 2>/dev/null && \
    echo -e "  ${G}✓${N} enforce_mode = 1"

# Show initial metrics
echo -e "\n  Initial metrics:"
bpftool map dump pinned "$PIN_DIR/metrics_map" 2>/dev/null | head -5 || \
    echo -e "  ${D}(metrics_map not available)${N}"

# Done
echo -e "\n${G}═══════════════════════════════════════════════════════════${N}"
echo -e "  ${B}XDP loaded and maps pinned.${N}"
echo -e "  Interface: $IFACE (mode: $MODE, driver: $DRIVER)"
echo -e "  Maps:      $PIN_DIR/"
echo -e ""
echo -e "  ${B}Next steps:${N}"
echo -e "    Terminal 1: python3 test/sim_plc_server.py --port 1502"
echo -e "    Terminal 2: python3 test/dpi_proxy_xdp.py --listen-port 10502"
echo -e "    Terminal 3: python3 test/sim_modbus_client.py --port 10502"
echo -e ""
echo -e "  ${B}Monitor:${N}"
echo -e "    watch -n1 'bpftool map dump pinned $PIN_DIR/metrics_map'"
echo -e "    bpftool map dump pinned $PIN_DIR/ban_map"
echo -e "${G}═══════════════════════════════════════════════════════════${N}"
