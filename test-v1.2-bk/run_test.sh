#!/usr/bin/env bash
# Aegis Forge Edge — Quick Start Test Runner
#
# Launches all three components needed for an end-to-end DPI test:
#   1. PLC Simulator (Modbus slave on port 1502)
#   2. DPI Proxy (enforcement gateway on port 10502)
#   3. Modbus Client (test traffic)
#
# Usage:
#   ./test/run_test.sh              # Run all scenarios
#   ./test/run_test.sh reads        # Run only legitimate reads
#   ./test/run_test.sh write        # Run only unauthorized write
#
# Or run each component in separate terminals:
#   Terminal 1: python3 test/sim_plc_server.py --port 1502
#   Terminal 2: python3 test/dpi_proxy.py --listen-port 10502 --backend-port 1502
#   Terminal 3: python3 test/sim_modbus_client.py --port 10502 --scenario all

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCENARIO="${1:-all}"

G='\033[92m'; R='\033[91m'; Y='\033[93m'; C='\033[96m'
B='\033[1m'; D='\033[2m'; N='\033[0m'

cleanup() {
    echo -e "\n${Y}Stopping components...${N}"
    kill $PLC_PID 2>/dev/null || true
    kill $PROXY_PID 2>/dev/null || true
    wait $PLC_PID 2>/dev/null || true
    wait $PROXY_PID 2>/dev/null || true
    echo -e "${G}Done.${N}"
}
trap cleanup EXIT

echo -e "${C}"
echo "╔══════════════════════════════════════════════════════════════╗"
echo "║       AEGIS FORGE — End-to-End DPI Test Runner              ║"
echo "╚══════════════════════════════════════════════════════════════╝"
echo -e "${N}"

# ── Start PLC Simulator ──
echo -e "${B}[1/3] Starting PLC Simulator on port 1502...${N}"
python3 "$SCRIPT_DIR/sim_plc_server.py" --port 1502 &
PLC_PID=$!
sleep 0.5

# Verify PLC is running
if ! kill -0 $PLC_PID 2>/dev/null; then
    echo -e "${R}Failed to start PLC simulator${N}"
    exit 1
fi
echo -e "  ${G}✓ PLC running (PID $PLC_PID)${N}\n"

# ── Start DPI Proxy ──
echo -e "${B}[2/3] Starting DPI Proxy on port 10502...${N}"
python3 "$SCRIPT_DIR/dpi_proxy.py" \
    --listen-port 10502 \
    --backend-port 1502 \
    --ban-duration 30 &
PROXY_PID=$!
sleep 0.5

if ! kill -0 $PROXY_PID 2>/dev/null; then
    echo -e "${R}Failed to start DPI proxy${N}"
    exit 1
fi
echo ""

# ── Wait for services ──
sleep 1

# ── Run Client Simulator ──
echo -e "${B}[3/3] Running Modbus Client (scenario: $SCENARIO)...${N}"
echo ""
python3 "$SCRIPT_DIR/sim_modbus_client.py" \
    --target 127.0.0.1 \
    --port 10502 \
    --scenario "$SCENARIO"

# ── Show Ledger ──
echo ""
if [ -f "aegis_ledger.jsonl" ]; then
    ENTRIES=$(wc -l < aegis_ledger.jsonl)
    echo -e "${B}═══ Ledger Summary ($ENTRIES entries) ═══${N}"
    echo ""
    python3 -c "
import json, sys
with open('aegis_ledger.jsonl') as f:
    for line in f:
        e = json.loads(line)
        v = '${G}ALLOW${N}' if e['verdict'] == 'ALLOW' else '${R}DENY${N}'
        print(f\"  #{e['seq']}  {v}  {e['action']:<6} {e['func_name']:<24} \"
              f\"unit={e['unit_id']}  reg={e['register_addr']:<4}  \"
              f\"{e['decision_us']}μs  {e['hash'][:12]}...\")
"
    echo ""
    echo -e "  ${D}Full ledger: cat aegis_ledger.jsonl | python3 -m json.tool${N}"
fi

echo ""
echo -e "${C}════════════════════════════════════════════════════════════${N}"
echo -e "  ${B}Test complete.${N} Components will stop when you press Ctrl+C."
echo -e "${C}════════════════════════════════════════════════════════════${N}"

# Keep running so you can inspect the DPI proxy logs
wait
