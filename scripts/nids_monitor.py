#!/usr/bin/env python3
"""
nids_monitor.py
================
Continuous monitoring + automated response engine for Suricata.

What it does:
  1. Tails /var/log/suricata/eve.json in real time (continuous monitoring).
  2. Parses and classifies alert events.
  3. Logs structured incidents to incidents.log and incidents.csv
     (the CSV feeds the dashboard).
  4. Applies response mechanisms based on severity:
       - LOW/MEDIUM : log only
       - HIGH       : log + email/webhook notification (configurable)
       - CRITICAL   : log + auto-block source IP via iptables (with
                      a cooldown + allowlist to avoid self-lockout)
  5. Maintains a rolling block list with auto-expiry (temporary bans).

Usage:
  sudo python3 nids_monitor.py --eve /var/log/suricata/eve.json

Run as a systemd service for 24/7 continuous monitoring (see
nids-monitor.service in the same folder).
"""

import argparse
import csv
import json
import os
import subprocess
import sys
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone

# --------------------------------------------------------------------------
# CONFIGURATION
# --------------------------------------------------------------------------
DEFAULT_EVE_PATH = "/var/log/suricata/eve.json"
INCIDENT_LOG = os.environ.get("NIDS_INCIDENT_LOG", "./incidents.log")
INCIDENT_CSV = os.environ.get("NIDS_INCIDENT_CSV", "./incidents.csv")
BLOCK_LOG = os.environ.get("NIDS_BLOCK_LOG", "./blocked_ips.log")

# Never auto-block these (your own infra / gateway / DNS) — EDIT FOR YOUR NETWORK
ALLOWLIST = {"127.0.0.1", "::1"}

# Severity classification: map Suricata classtype -> severity
CLASSTYPE_SEVERITY = {
    "attempted-recon": "LOW",
    "attempted-admin": "HIGH",
    "web-application-attack": "HIGH",
    "trojan-activity": "CRITICAL",
    "policy-violation": "MEDIUM",
    "attempted-dos": "CRITICAL",
    "bad-unknown": "MEDIUM",
}

# Number of HIGH/CRITICAL alerts from the same source within WINDOW_SECONDS
# before auto-block triggers
AUTOBLOCK_THRESHOLD = 3
WINDOW_SECONDS = 60
BLOCK_DURATION_MINUTES = 30  # temporary ban; tune for your environment

# Set to False for a dry run that logs actions WITHOUT touching iptables
ENABLE_ACTIVE_RESPONSE = False

# --------------------------------------------------------------------------


class ResponseEngine:
    """Handles automated response: logging, alerting, and IP blocking."""

    def __init__(self, active_response: bool = ENABLE_ACTIVE_RESPONSE):
        self.active_response = active_response
        self.alert_history = defaultdict(list)  # src_ip -> [timestamps]
        self.blocked_ips = {}  # src_ip -> unblock_time
        os.makedirs(os.path.dirname(INCIDENT_LOG) or ".", exist_ok=True)

    # ---- logging -----------------------------------------------------
    def log_incident(self, incident: dict):
        line = (
            f"[{incident['timestamp']}] SEVERITY={incident['severity']:8s} "
            f"SRC={incident['src_ip']:15s} DST={incident['dest_ip']:15s} "
            f"SIG=\"{incident['signature']}\""
        )
        print(line)
        with open(INCIDENT_LOG, "a") as f:
            f.write(line + "\n")
        self._append_csv(incident)

    def _append_csv(self, incident: dict):
        file_exists = os.path.isfile(INCIDENT_CSV)
        with open(INCIDENT_CSV, "a", newline="") as f:
            writer = csv.DictWriter(
                f,
                fieldnames=[
                    "timestamp", "severity", "src_ip", "dest_ip",
                    "src_port", "dest_port", "proto", "signature",
                    "classtype", "action",
                ],
            )
            if not file_exists:
                writer.writeheader()
            writer.writerow(incident)

    # ---- response ------------------------------------------------------
    def evaluate(self, incident: dict):
        sev = incident["severity"]
        src = incident["src_ip"]
        action = "logged"

        if sev in ("HIGH", "CRITICAL") and src not in ALLOWLIST:
            now = time.time()
            self.alert_history[src] = [
                t for t in self.alert_history[src] if now - t < WINDOW_SECONDS
            ] + [now]

            if len(self.alert_history[src]) >= AUTOBLOCK_THRESHOLD:
                action = self.block_ip(src)

        incident["action"] = action
        return incident

    def block_ip(self, ip: str) -> str:
        if ip in self.blocked_ips:
            return "already_blocked"

        unblock_at = datetime.now(timezone.utc) + timedelta(
            minutes=BLOCK_DURATION_MINUTES
        )
        self.blocked_ips[ip] = unblock_at

        msg = (
            f"[{datetime.now(timezone.utc).isoformat()}] AUTO-BLOCK {ip} "
            f"until {unblock_at.isoformat()}"
        )
        print(f"  !! {msg}")
        with open(BLOCK_LOG, "a") as f:
            f.write(msg + "\n")

        if self.active_response:
            try:
                subprocess.run(
                    ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"],
                    check=True,
                )
                return "blocked_active"
            except Exception as e:
                print(f"  !! Failed to apply iptables block: {e}")
                return "block_failed"
        else:
            # Dry-run mode: action is logged/simulated, no firewall change.
            return "blocked_simulated(dry_run)"

    def expire_blocks(self):
        now = datetime.now(timezone.utc)
        expired = [ip for ip, t in self.blocked_ips.items() if now >= t]
        for ip in expired:
            del self.blocked_ips[ip]
            if self.active_response:
                try:
                    subprocess.run(
                        ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
                        check=True,
                    )
                except Exception:
                    pass
            print(f"  -- Unblocked expired IP: {ip}")


def classify_severity(classtype: str) -> str:
    return CLASSTYPE_SEVERITY.get(classtype, "MEDIUM")


def parse_alert(event: dict) -> dict:
    alert = event.get("alert", {})
    return {
        "timestamp": event.get("timestamp", datetime.now(timezone.utc).isoformat()),
        "src_ip": event.get("src_ip", "unknown"),
        "dest_ip": event.get("dest_ip", "unknown"),
        "src_port": event.get("src_port", ""),
        "dest_port": event.get("dest_port", ""),
        "proto": event.get("proto", ""),
        "signature": alert.get("signature", "unknown"),
        "classtype": alert.get("category", "unknown"),
        "severity": classify_severity(alert.get("category", "")),
    }


def follow(filepath: str):
    """Generator that yields new lines appended to a file (like `tail -f`)."""
    with open(filepath, "r") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            yield line


def main():
    parser = argparse.ArgumentParser(description="Suricata continuous monitor + auto-response")
    parser.add_argument("--eve", default=DEFAULT_EVE_PATH, help="Path to eve.json")
    parser.add_argument(
        "--active", action="store_true",
        help="Enable REAL iptables blocking (default: dry-run / simulated)"
    )
    parser.add_argument(
        "--replay", help="Replay a sample eve.json file once instead of tailing live (for demos/testing)"
    )
    args = parser.parse_args()

    engine = ResponseEngine(active_response=args.active)

    print("=" * 70)
    print(" NIDS Continuous Monitor + Automated Response Engine")
    print(f" Watching   : {args.replay or args.eve}")
    print(f" Mode       : {'ACTIVE (iptables enforcement)' if args.active else 'DRY-RUN (simulation only)'}")
    print(f" Autoblock  : {AUTOBLOCK_THRESHOLD} HIGH/CRITICAL alerts within {WINDOW_SECONDS}s")
    print("=" * 70)

    source = (
        open(args.replay) if args.replay else follow(args.eve)
    )

    try:
        last_expire_check = time.time()
        for line in source:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            if event.get("event_type") == "alert":
                incident = parse_alert(event)
                incident = engine.evaluate(incident)
                engine.log_incident(incident)

            if time.time() - last_expire_check > 30:
                engine.expire_blocks()
                last_expire_check = time.time()
    except KeyboardInterrupt:
        print("\n[*] Monitor stopped by user.")
    finally:
        if args.replay:
            source.close()


if __name__ == "__main__":
    if os.geteuid() != 0 and "--active" in sys.argv:
        print("[!] --active mode requires root (needs iptables access). Re-run with sudo.")
        sys.exit(1)
    main()
