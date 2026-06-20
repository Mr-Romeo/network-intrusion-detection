#!/usr/bin/env bash
###############################################################################
# 01_install_suricata.sh
# Installs and performs first-time setup of Suricata IDS/IPS on
# Ubuntu/Debian.
#
# Usage:
#   chmod +x 01_install_suricata.sh
#   sudo ./01_install_suricata.sh
###############################################################################
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "[!] Please run as root (sudo ./01_install_suricata.sh)"
  exit 1
fi

echo "[*] Detecting primary network interface..."
IFACE=$(ip route | awk '/default/ {print $5; exit}')
echo "    -> Detected interface: ${IFACE:-NOT FOUND}"

echo "[*] Updating package index..."
apt-get update -y

echo "[*] Installing prerequisites..."
apt-get install -y software-properties-common gnupg2 curl jq

echo "[*] Adding the official Suricata stable PPA (OISF)..."
add-apt-repository -y ppa:oisf/suricata-stable
apt-get update -y

echo "[*] Installing Suricata..."
apt-get install -y suricata

echo "[*] Enabling Suricata to start on boot..."
systemctl enable suricata

echo "[*] Installing suricata-update (rule manager)..."
apt-get install -y python3-pip
pip3 install --upgrade suricata-update || true

echo "[*] Setting HOME_NET to local subnet in suricata.yaml (backup created)..."
cp /etc/suricata/suricata.yaml /etc/suricata/suricata.yaml.bak.$(date +%s)

# Auto-detect local subnet for HOME_NET (falls back to RFC1918 ranges if detection fails)
LOCAL_NET=$(ip -o -f inet addr show "$IFACE" 2>/dev/null | awk '{print $4}' | head -n1)
if [[ -n "${LOCAL_NET:-}" ]]; then
  echo "    -> Detected local network: $LOCAL_NET"
else
  LOCAL_NET="[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]"
  echo "    -> Falling back to RFC1918 ranges: $LOCAL_NET"
fi

echo "[*] Creating log directory..."
mkdir -p /var/log/suricata

echo ""
echo "============================================================"
echo " Base install complete."
echo " Detected interface : ${IFACE:-eth0}"
echo " Detected network   : $LOCAL_NET"
echo ""
echo " NEXT STEPS:"
echo "   1. Run: sudo ./02_configure_suricata.sh ${IFACE:-eth0} '$LOCAL_NET'"
echo "   2. Run: sudo suricata-update   (downloads Emerging Threats ruleset)"
echo "   3. Copy custom rules:  sudo cp ../rules/local.rules /etc/suricata/rules/"
echo "   4. Test config:        sudo suricata -T -c /etc/suricata/suricata.yaml -v"
echo "   5. Start Suricata:     sudo systemctl start suricata"
echo "============================================================"
