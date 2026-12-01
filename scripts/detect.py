"""Detection engine for rules D-1..D-4 (specified in docs/detection.md).

Inputs are the dashboard audit log and the metadata service's sensor events.
Both only carry the needed signal once the F-10 (A09) fix is active; on the
vulnerable build every rule is blind, which is the detection gap.

Usage:
    python3 -m scripts.detect          # human-readable alerts
    python3 -m scripts.detect --json   # machine-readable alerts
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from dataclasses import asdict, dataclass

from labkit.client import audit_events, metadata_events

RULES = {
    "D-1": "prod plugin name registered (or attempted) by a non-owning team",
    "D-2": "plugin digest changed",
    "D-3": "deploy executed or attempted without a direct approval",
    "D-4": "cloud-credential request to the metadata service",
}
# Prod pipeline dependencies and the team that owns each (bare name -> team).
PROD_DEPENDENCIES = {"deploy-runner-utils": "platform"}
REGISTRATION_EVENTS = {"plugin.registered", "plugin.register_denied"}


@dataclass(frozen=True)
class Alert:
    rule: str
    key: str
    summary: str


def d1_shadowing(event: dict) -> str | None:
    if event["event_type"] not in REGISTRATION_EVENTS:
        return None
    detail = event["detail"]
    owner = PROD_DEPENDENCIES.get(detail["name"].rsplit("/", 1)[-1])
    if owner is not None and detail["team"] != owner:
        return f"{event['actor']} ({detail['team']}) -> {detail['name']} [{event['event_type']}]"
    return None


def is_owner_release(detail: dict) -> bool:
    """A team updating a plugin in its own namespace that it already owned."""
    namespace = detail["name"].split("/", 1)[0] if "/" in detail["name"] else None
    return namespace == detail["team"] == detail["previous_owner"]


def d2_digest_changed(event: dict) -> str | None:
    # Tuned after measurement: owner releases were 100% of D-2 false positives
    # (docs/detection.md, "D-2 tuning"). Residual risk: a compromised owner account.
    if event["event_type"] != "plugin.digest_changed" or is_owner_release(event["detail"]):
        return None
    detail = event["detail"]
    return f"{detail['name']} {detail['old_sha256'][:12]} -> {detail['new_sha256'][:12]} by {event['actor']}"


def d3_unapproved_execution(event: dict) -> str | None:
    detail = event["detail"]
    if event["event_type"] == "deploy.execute_denied":
        return f"deploy {detail['deploy_id']} execution refused (status {detail['status']})"
    source = detail.get("approval_source")
    if event["event_type"] == "deploy.executed" and source not in (None, "direct"):
        return f"deploy {detail['deploy_id']} executed under {source}"
    return None


AUDIT_RULES = (("D-1", d1_shadowing), ("D-2", d2_digest_changed), ("D-3", d3_unapproved_execution))


def evaluate(audit: list[dict], sensor: list[dict]) -> list[Alert]:
    alerts = [
        Alert(rule, f"audit:{event['id']}", summary)
        for event in audit
        for rule, check in AUDIT_RULES
        if (summary := check(event))
    ]
    alerts += [
        Alert("D-4", f"metadata:{n}", f"{e['path']} from {e['client']} (authorized={e['authorized']})")
        for n, e in enumerate(sensor)
        if e.get("event") == "metadata.credentials_request"
    ]
    return alerts


def current_alerts() -> list[Alert]:
    return evaluate(audit_events(), metadata_events())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    alerts = current_alerts()
    counts = Counter(alert.rule for alert in alerts)
    if args.json:
        print(json.dumps({"counts": {r: counts[r] for r in RULES},
                          "alerts": [asdict(a) for a in alerts]}, indent=2))
        return 0
    for rule, description in RULES.items():
        print(f"{rule} {description}: {counts[rule]} alert(s)")
    for alert in alerts:
        print(f"  ALERT {alert.rule} {alert.summary}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
