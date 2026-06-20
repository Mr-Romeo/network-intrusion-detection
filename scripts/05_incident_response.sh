#!/usr/bin/env bash
###############################################################################
# 05_incident_response.sh
# Manual incident-response helper for analysts triaging Suricata alerts.
# Provides quick actions: investigate an IP, block/unblock, and snapshot
# evidence for a given source IP from the eve.json log.
#
# Usage:
#   sudo ./05_incident_response.sh investigate <ip>
#   sudo ./05_incident_response.sh block <ip> [duration_minutes]
#   sudo ./05_incident_response.sh unblock <ip>
#   sudo ./05_incident_response.sh list-blocked
#   sudo ./05_incident_response.sh snapshot <ip> <output_dir>
###############################################################################
set -euo pipefail

EVE="/var/log/suricata/eve.json"
ACTION="${1:-}"
IP="${2:-}"

usage() {
  echo "Usage: $0 {investigate|block|unblock|list-blocked|snapshot} [ip] [extra]"
  exit 1
}

case "$ACTION" in
  investigate)
    [[ -z "$IP" ]] && usage
    echo "[*] Alert history for $IP (last 50 matches):"
    jq -c --arg ip "$IP" \
      'select(.event_type=="alert" and (.src_ip==$ip or .dest_ip==$ip)) |
       {ts: .timestamp, src: .src_ip, dst: .dest_ip, sig: .alert.signature, cat: .alert.category}' \
      "$EVE" | tail -n 50
    echo ""
    echo "[*] Alert count by signature for $IP:"
    jq -r --arg ip "$IP" \
      'select(.event_type=="alert" and .src_ip==$ip) | .alert.signature' \
      "$EVE" | sort | uniq -c | sort -rn
    ;;

  block)
    [[ -z "$IP" ]] && usage
    DURATION="${3:-30}"
    echo "[*] Blocking $IP via iptables (manual action, analyst-confirmed)..."
    iptables -I INPUT -s "$IP" -j DROP
    echo "[*] Blocked. To auto-remove in ${DURATION} minutes, run in background:"
    echo "    (sleep $((DURATION*60)) && iptables -D INPUT -s $IP -j DROP) &"
    echo "$(date -u +%FT%TZ) MANUAL-BLOCK $IP duration=${DURATION}m" >> ./manual_actions.log
    ;;

  unblock)
    [[ -z "$IP" ]] && usage
    echo "[*] Removing block for $IP..."
    iptables -D INPUT -s "$IP" -j DROP || echo "    (no matching rule found)"
    echo "$(date -u +%FT%TZ) MANUAL-UNBLOCK $IP" >> ./manual_actions.log
    ;;

  list-blocked)
    echo "[*] Currently blocked IPs (iptables INPUT chain, DROP rules):"
    iptables -L INPUT -n -v | grep DROP || echo "    None."
    ;;

  snapshot)
    [[ -z "$IP" ]] && usage
    OUTDIR="${3:-./evidence}"
    mkdir -p "$OUTDIR"
    TS=$(date -u +%Y%m%dT%H%M%SZ)
    OUTFILE="$OUTDIR/evidence_${IP}_${TS}.json"
    echo "[*] Capturing evidence snapshot for $IP -> $OUTFILE"
    jq -c --arg ip "$IP" \
      'select(.event_type=="alert" and (.src_ip==$ip or .dest_ip==$ip))' \
      "$EVE" > "$OUTFILE"
    echo "    -> $(wc -l < "$OUTFILE") events captured."
    echo "    -> SHA256: $(sha256sum "$OUTFILE" | awk '{print $1}')"
    ;;

  *)
    usage
    ;;
esac
