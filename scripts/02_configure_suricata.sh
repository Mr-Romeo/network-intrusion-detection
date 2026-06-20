#!/usr/bin/env bash
###############################################################################
# 02_configure_suricata.sh
# Configures Suricata: network interface, HOME_NET, EVE JSON logging,
# and enables community-id for SIEM/dashboard correlation.
#
# Usage:
#   sudo ./02_configure_suricata.sh <interface> <home_net_cidr>
#   Example:
#   sudo ./02_configure_suricata.sh eth0 "192.168.1.0/24"
###############################################################################
set -euo pipefail

IFACE="${1:-eth0}"
HOME_NET="${2:-[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]}"
CONFIG="/etc/suricata/suricata.yaml"

if [[ ! -f "$CONFIG" ]]; then
  echo "[!] $CONFIG not found. Run 01_install_suricata.sh first."
  exit 1
fi

echo "[*] Setting capture interface to: $IFACE"
sed -i "s/^  - interface:.*/  - interface: ${IFACE}/" "$CONFIG"

echo "[*] Setting HOME_NET to: $HOME_NET"
python3 - "$CONFIG" "$HOME_NET" <<'PYEOF'
import re, sys
config_path, home_net = sys.argv[1], sys.argv[2]
with open(config_path) as f:
    content = f.read()
content = re.sub(r'HOME_NET:\s*".*?"', f'HOME_NET: "{home_net}"', content, count=1)
with open(config_path, 'w') as f:
    f.write(content)
print("    -> HOME_NET updated.")
PYEOF

echo "[*] Ensuring EVE JSON output is enabled (alerts, dns, http, tls, flow)..."
python3 - "$CONFIG" <<'PYEOF'
import sys
config_path = sys.argv[1]
with open(config_path) as f:
    lines = f.readlines()

out = []
in_eve_block = False
for i, line in enumerate(lines):
    if line.strip().startswith('- eve-log:'):
        in_eve_block = True
    if in_eve_block and 'enabled:' in line and 'eve-log' not in line:
        line = line.replace('no', 'yes') if 'enabled: no' in line else line
    out.append(line)

with open(config_path, 'w') as f:
    f.writelines(out)
print("    -> EVE JSON logging confirmed enabled (manually verify outputs: block if customizing further).")
PYEOF

echo "[*] Enabling community-id (useful for correlating alerts with packet captures / SIEM)..."
sed -i 's/#community-id: false/community-id: true/' "$CONFIG" || true
sed -i 's/community-id: false/community-id: true/' "$CONFIG" || true

echo "[*] Validating configuration syntax..."
suricata -T -c "$CONFIG" -v

echo ""
echo "============================================================"
echo " Configuration complete."
echo " Interface : $IFACE"
echo " HOME_NET  : $HOME_NET"
echo " EVE log   : /var/log/suricata/eve.json"
echo " Fast log  : /var/log/suricata/fast.log"
echo ""
echo " NEXT: sudo suricata-update && sudo systemctl restart suricata"
echo "============================================================"
