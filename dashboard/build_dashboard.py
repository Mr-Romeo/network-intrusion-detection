#!/usr/bin/env python3
"""
build_dashboard.py
===================
Regenerates dashboard.html by embedding the latest incidents.csv data
(produced by nids_monitor.py) into the dashboard template.

Run this any time after the monitor has logged new incidents, to refresh
the visual dashboard:

    python3 build_dashboard.py \
        --csv ../scripts/incidents.csv \
        --template dashboard_template_src.html \
        --out dashboard.html

Then open dashboard.html in any browser, or serve it:
    python3 -m http.server 8080 --directory .
"""
import argparse
import csv
import json
import os


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", default="../scripts/incidents.csv")
    parser.add_argument("--template", default="dashboard_template_src.html")
    parser.add_argument("--out", default="dashboard.html")
    args = parser.parse_args()

    if not os.path.isfile(args.csv):
        raise SystemExit(f"[!] CSV not found: {args.csv}. Run nids_monitor.py first.")

    with open(args.csv) as f:
        rows = list(csv.DictReader(f))

    with open(args.template) as f:
        template = f.read()

    final = template.replace("__DATA__", json.dumps(rows))

    with open(args.out, "w") as f:
        f.write(final)

    print(f"[*] Dashboard rebuilt: {args.out} ({len(rows)} incidents embedded)")


if __name__ == "__main__":
    main()
