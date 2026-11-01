#!/bin/bash
# Aegis demo — clean reset before a fresh run
echo "Stopping proxy..."
pkill -f dpi_multi_proxy.py 2>/dev/null
sleep 1
echo "Clearing ledger..."
rm -f ~/OT-Cybersecurity/aegis-mvp-old-v1.1/aegis_ledger.jsonl
rm -f ~/OT-Cybersecurity/aegis-mvp-old-v1.1/test/aegis_ledger.jsonl
echo "Clearing kernel ban map..."
sudo bpftool map delete pinned /sys/fs/bpf/aegis/ban_map key 0x0a 0x0a 0x0a 0x02 2>/dev/null
echo "Reset complete. Start the proxy when ready."
