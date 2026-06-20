# Network Intrusion Detection System (NIDS) — Suricata-Based

A complete, working Network Intrusion Detection System built on **Suricata**,
covering all five project requirements:

| # | Requirement | Implementation |
|---|-------------|----------------|
| 1 | Set up a network-based IDS | `scripts/01_install_suricata.sh`, `02_configure_suricata.sh` |
| 2 | Configure rules and alerts | `rules/local.rules` (28 custom signatures) + Emerging Threats Open ruleset |
| 3 | Monitor network traffic continuously | `scripts/nids_monitor.py` + `configs/nids-monitor.service` (24/7 systemd daemon) |
| 4 | Implement response mechanisms | Auto-block engine inside `nids_monitor.py` + `scripts/05_incident_response.sh` (manual analyst actions) |
| 5 | Visualize detected attacks | `dashboard/dashboard.html` (self-contained SOC dashboard) |

---

## Project Structure

```
nids-project/
├── scripts/
│   ├── 01_install_suricata.sh       # Installs Suricata + suricata-update
│   ├── 02_configure_suricata.sh     # Sets interface, HOME_NET, EVE JSON logging
│   ├── 03_setup_rules.sh            # Pulls ET Open ruleset + installs local.rules
│   ├── 04_generate_test_traffic.sh  # Safe test traffic generator (scans, SQLi, XSS)
│   ├── 05_incident_response.sh      # Manual analyst actions: investigate/block/snapshot
│   ├── nids_monitor.py              # Continuous monitor + automated response engine
│   ├── incidents.log                # Human-readable incident log (generated)
│   ├── incidents.csv                # Structured incident log (feeds dashboard)
│   └── blocked_ips.log              # Record of auto-blocked IPs (generated)
├── rules/
│   └── local.rules                  # 28 custom Suricata detection signatures
├── configs/
│   └── nids-monitor.service         # systemd unit for 24/7 monitoring
├── dashboard/
│   ├── dashboard.html               # READY-TO-OPEN dashboard (demo data embedded)
│   ├── dashboard_template_src.html  # Template used to rebuild the dashboard
│   └── build_dashboard.py           # Regenerates dashboard.html from live incidents.csv
├── sample-logs/
│   └── sample_eve.json              # 188-event simulated 24h traffic sample
└── docs/
    └── NIDS_Project_Report.docx     # Full project report (methodology, results, screenshots)
```

---

## Quick Start (Demo — no Suricata install required)

The dashboard and monitor were already run once against simulated traffic so
you can see the whole pipeline working immediately:

```bash
# View the dashboard right now
open dashboard/dashboard.html        # macOS
xdg-open dashboard/dashboard.html    # Linux
# or just double-click the file
```

To re-run the detection + response pipeline against the sample data yourself:

```bash
cd scripts
python3 nids_monitor.py --replay ../sample-logs/sample_eve.json
```

This prints each alert as it's classified and shows automated blocks firing
in real time. Output is written to `incidents.log`, `incidents.csv`, and
`blocked_ips.log`.

To rebuild the dashboard from fresh incident data:

```bash
cd dashboard
python3 build_dashboard.py --csv ../scripts/incidents.csv
```

---

## Full Deployment (Real Suricata on a Linux box/VM)

**Requirements:** Ubuntu/Debian 20.04+, root access, a network interface to
monitor (or a SPAN/mirror port for production use).

```bash
# 1. Install Suricata
sudo ./scripts/01_install_suricata.sh

# 2. Configure interface + HOME_NET (replace with your values)
sudo ./scripts/02_configure_suricata.sh eth0 "192.168.1.0/24"

# 3. Pull community rules + install custom rules
sudo ./scripts/03_setup_rules.sh

# 4. Start Suricata
sudo systemctl start suricata
sudo systemctl status suricata

# 5. Deploy the continuous monitor as a service
sudo mkdir -p /opt/nids-project
sudo cp -r scripts rules configs /opt/nids-project/
sudo cp configs/nids-monitor.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now nids-monitor
journalctl -u nids-monitor -f          # watch live alerts + responses

# 6. (From a separate authorized test machine) generate test traffic
./scripts/04_generate_test_traffic.sh <suricata_host_ip>

# 7. Rebuild the dashboard with real data any time
cd dashboard
python3 build_dashboard.py --csv /opt/nids-project/scripts/incidents.csv
```

### Manual incident response

```bash
sudo ./scripts/05_incident_response.sh investigate 203.0.113.45
sudo ./scripts/05_incident_response.sh block 203.0.113.45 60
sudo ./scripts/05_incident_response.sh list-blocked
sudo ./scripts/05_incident_response.sh snapshot 203.0.113.45 ./evidence
```

---

## How Detection & Response Works

1. **Suricata** inspects all traffic on the configured interface against
   two rule sets: the community-maintained **Emerging Threats Open**
   ruleset and our **28 custom rules** (`rules/local.rules`) covering
   recon/scanning, brute force, web attacks (SQLi/XSS/traversal),
   malware/C2 indicators, policy violations, and DoS/flooding.
2. Matches are written as structured JSON events to `eve.json`
   (Suricata's "EVE" log format).
3. **`nids_monitor.py`** tails `eve.json` continuously (like `tail -f`),
   parses each alert, and classifies it into LOW/MEDIUM/HIGH/CRITICAL
   severity based on the Suricata `classtype`.
4. **Response logic**: if a single source IP generates **3+ HIGH/CRITICAL
   alerts within 60 seconds**, the engine automatically blocks that IP via
   `iptables` for 30 minutes (configurable), then auto-expires the block.
   An allowlist prevents accidental self-lockout.
5. Every incident and every response action is logged to `incidents.csv`,
   which the **dashboard** visualizes: KPI counters, a 24h stacked alert
   timeline, severity distribution, top attacking IPs, a live alert feed,
   and an automated-response audit trail.

### Why a dry-run mode exists

`nids_monitor.py` defaults to **simulated** blocking (`action: "blocked_simulated(dry_run)"`)
so it's safe to demo without root or without affecting real firewall rules.
Pass `--active` (and run as root) to enable real `iptables` enforcement in
production.

---

## Tuning Notes

- Adjust `threshold: count/seconds` values in `local.rules` to match your
  network's real baseline traffic and reduce false positives.
- Adjust `AUTOBLOCK_THRESHOLD`, `WINDOW_SECONDS`, and `BLOCK_DURATION_MINUTES`
  at the top of `nids_monitor.py` to change how aggressively the system
  auto-responds.
- Add your gateway/DNS/monitoring IPs to `ALLOWLIST` in `nids_monitor.py`
  before enabling `--active` mode, to avoid blocking infrastructure you rely on.

## Ethical & Legal Note

Only run the test-traffic generator (`04_generate_test_traffic.sh`) and any
scanning tools against systems you own or have explicit written authorization
to test. Unauthorized scanning or intrusion testing is illegal in most
jurisdictions.
