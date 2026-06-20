#!/usr/bin/env bash
###############################################################################
# 03_setup_rules.sh
# Pulls the free Emerging Threats Open ruleset via suricata-update,
# installs our custom local.rules, and reloads Suricata.
#
# Usage: sudo ./03_setup_rules.sh
###############################################################################
set -euo pipefail

RULES_DIR="/etc/suricata/rules"
LOCAL_RULES_SRC="$(dirname "$0")/../rules/local.rules"

echo "[*] Updating Suricata rule index..."
suricata-update update-sources || true

echo "[*] Enabling Emerging Threats Open ruleset (free, community-maintained)..."
suricata-update enable-source et/open

echo "[*] Downloading and compiling rules..."
suricata-update

echo "[*] Installing custom local.rules..."
mkdir -p "$RULES_DIR"
cp "$LOCAL_RULES_SRC" "$RULES_DIR/local.rules"

echo "[*] Registering local.rules in suricata.yaml (if not already present)..."
if ! grep -q "local.rules" /etc/suricata/suricata.yaml; then
  python3 - <<'PYEOF'
import re
path = "/etc/suricata/suricata.yaml"
with open(path) as f:
    content = f.read()
content = re.sub(
    r'(rule-files:\n)',
    r'\1  - local.rules\n',
    content,
    count=1
)
with open(path, 'w') as f:
    f.write(content)
print("    -> local.rules added to rule-files list.")
PYEOF
else
  echo "    -> local.rules already registered."
fi

echo "[*] Validating rule syntax..."
suricata -T -c /etc/suricata/suricata.yaml -v

echo "[*] Restarting Suricata to apply rules..."
systemctl restart suricata
sleep 2
systemctl status suricata --no-pager -l | head -n 15

echo ""
echo "============================================================"
echo " Rules deployed:"
echo "   - Emerging Threats Open ruleset (community)"
echo "   - Custom local.rules ($(grep -c '^alert' "$RULES_DIR/local.rules") custom signatures)"
echo " Total active rules:"
suricata --list-keywords=all > /dev/null 2>&1 || true
echo "============================================================"
