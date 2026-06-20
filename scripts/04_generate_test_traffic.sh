#!/usr/bin/env bash
###############################################################################
# 04_generate_test_traffic.sh
# Generates SAFE, LOCAL test traffic to verify your IDS rules are firing.
# Run this from a DIFFERENT machine/VM than the one running Suricata,
# pointed at the Suricata box's IP, on a network you own/control.
#
# Usage:
#   ./04_generate_test_traffic.sh <target_ip>
#
# Requires: nmap, hping3, curl (apt-get install nmap hping3 curl)
###############################################################################
set -euo pipefail

TARGET="${1:-}"
if [[ -z "$TARGET" ]]; then
  echo "Usage: $0 <target_ip>"
  exit 1
fi

echo "[*] LEGAL/ETHICAL NOTICE: Only run this against systems you own or"
echo "    have explicit written authorization to test. Unauthorized scanning"
echo "    is illegal in most jurisdictions."
read -rp "    Type 'yes' to confirm you have authorization: " CONFIRM
if [[ "$CONFIRM" != "yes" ]]; then
  echo "Aborted."
  exit 1
fi

echo ""
echo "[*] Test 1/6: Nmap SYN scan (triggers sid:1000001)..."
nmap -sS -T4 -p 1-200 "$TARGET" || true
sleep 2

echo "[*] Test 2/6: Nmap NULL scan (triggers sid:1000002)..."
nmap -sN -p 1-50 "$TARGET" || true
sleep 2

echo "[*] Test 3/6: ICMP ping sweep (triggers sid:1000005)..."
for i in {1..12}; do ping -c 1 -W 1 "$TARGET" >/dev/null 2>&1; done
sleep 2

echo "[*] Test 4/6: SSH connection flood - simulated brute force (triggers sid:1000101)..."
for i in {1..6}; do
  (timeout 1 bash -c "echo > /dev/tcp/$TARGET/22") 2>/dev/null || true
done
sleep 2

echo "[*] Test 5/6: HTTP SQLi-style request (triggers sid:1000201/1000202)..."
curl -s "http://$TARGET/index.php?id=1' UNION SELECT 1,2,3--" -o /dev/null || true
sleep 1

echo "[*] Test 6/6: HTTP XSS-style request (triggers sid:1000203)..."
curl -s "http://$TARGET/search?q=<script>alert(1)</script>" -o /dev/null || true

echo ""
echo "============================================================"
echo " Test traffic sent. On the Suricata host, check for alerts:"
echo "   sudo tail -f /var/log/suricata/fast.log"
echo "   sudo jq 'select(.event_type==\"alert\")' /var/log/suricata/eve.json | tail -50"
echo "============================================================"
