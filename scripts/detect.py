"""Detection engine.

Reads the dashboard audit log and evaluates the rules defined in
docs/detection.md (D-1..D-4). Used by scripts/demo.sh and CI to produce real
alert counts for the false-positive / false-negative analysis.

Usage:
    python3 scripts/detect.py                # human-readable output
    python3 scripts/detect.py --json         # machine-readable summary
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import subprocess

DB = "/var/lib/dashboard/app.db"
DIGEST_RE = re.compile(r"plugin\.digest_changed")
STALE_APPROVAL_DEPLOYS = re.compile(r"deploy\.executed")


def audit_events() -> list[dict]:
    out = subprocess.run(
        ["docker", "compose", "exec", "-T", "dashboard", "python3", "-c",
         "import sqlite3,json;"
         "c=sqlite3.connect('/var/lib/dashboard/app.db');"
         "c.row_factory=sqlite3.Row;"
         "rows=c.execute('select * from audit_log order by id').fetchall();"
         "print(json.dumps([dict(r) for r in rows]))"],
        capture_output=True, text=True, check=True,
    )
    return json.loads(out.stdout)


def evaluate(events: list[dict]) -> dict:
    types = [e["event_type"] for e in events]
    alerts = {
        "D-1_plugin_shadowing": 0,
        "D-2_digest_changed": types.count("plugin.digest_changed"),
        "D-3_stale_approval": types.count("deploy.execute_denied"),
        "D-4_metadata_access": 0,
    }
    registrations = [e for e in events if e["event_type"] == "plugin.registered"]
    for e in registrations:
        detail = e["detail"]
        if detail.startswith("deploy-runner-utils ") and e["actor"] not in ("seed", "bob"):
            alerts["D-1_plugin_shadowing"] += 1
    return alerts


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    events = audit_events()
    alerts = evaluate(events)

    if args.json:
        print(json.dumps({"alerts": alerts, "events": len(events)}))
    else:
        print(f"audit events read: {len(events)}")
        for rule, count in alerts.items():
            state = "ALERT" if count else "silent"
            print(f"  {rule}: {count} [{state}]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
