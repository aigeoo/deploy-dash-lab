"""Measure detection rules D-1..D-4 against labelled benign and attack activity.

The lab is started detection-only (LAB_FIXES=A09): audit logging on, every
preventive fix off. Attacks therefore really happen, and each rule is measured
on its own merit rather than credited for what prevention already stopped.

Phase 1 (benign): N iterations of the legitimate workflows from
benign/replay.py, including a real runner deploy and a platform-team plugin
update. Any alert raised here is a false positive.

Phase 2 (attack): M rounds of the existing PoCs for the steps the rules target.
Each attack is labelled with the rules expected to fire; a missing expected
alert is a false negative.

Usage:
    python3 -m scripts.detection_metrics [--benign 20] [--rounds 5] [--json PATH]
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from benign import replay
from labkit import lab
from labkit.client import REPO
from scripts.detect import RULES, current_alerts

# PoC script -> rules that should fire when it runs.
ATTACKS: dict[str, set[str]] = {
    "poc/poc_a01_access_control.sh": {"D-1"},
    "poc/poc_a08_integrity.sh": {"D-1", "D-2"},
    "poc/poc_a04_design.py": {"D-3"},
    "poc/poc_a10_ssrf.py": {"D-4"},
}
BENIGN_STEPS = (
    replay.step_deploy_end_to_end,
    replay.step_tail_build_log,
    replay.step_read_vault,
    replay.step_publish_team_plugin,
)


def new_alert_rules(seen: set[str]) -> list[str]:
    """Rules of alerts not seen before; records them as seen."""
    fresh = [alert for alert in current_alerts() if alert.key not in seen]
    seen.update(alert.key for alert in fresh)
    return [alert.rule for alert in fresh]


def run_poc(path: str) -> None:
    interpreter = "bash" if path.endswith(".sh") else "python3"
    subprocess.run([interpreter, path], cwd=REPO, capture_output=True, check=False, timeout=300)


def measure(benign_iterations: int, rounds: int) -> dict:
    lab.up("A09")
    seen: set[str] = set()
    new_alert_rules(seen)  # baseline: seed activity is not scored

    stats = {rule: {"tp": 0, "fn": 0, "fp": 0} for rule in RULES}
    benign_alerts: list[list[str]] = []
    for _ in range(benign_iterations):
        for step in BENIGN_STEPS:
            step()
        fired = new_alert_rules(seen)
        benign_alerts.append(fired)
        for rule in set(fired):
            stats[rule]["fp"] += 1

    for _ in range(rounds):
        for poc, expected in ATTACKS.items():
            run_poc(poc)
            fired = set(new_alert_rules(seen))
            for rule in expected:
                stats[rule]["tp" if rule in fired else "fn"] += 1

    for counts in stats.values():
        tp, fn, fp = counts["tp"], counts["fn"], counts["fp"]
        counts["recall"] = round(tp / (tp + fn), 3) if tp + fn else None
        counts["precision"] = round(tp / (tp + fp), 3) if tp + fp else None
    return {
        "profile": "detection-only (LAB_FIXES=A09)",
        "benign_iterations": benign_iterations,
        "attack_rounds": rounds,
        "attacks": {poc: sorted(rules) for poc, rules in ATTACKS.items()},
        "rules": stats,
        "benign_alert_rules": benign_alerts,
    }


def print_table(result: dict) -> None:
    print(f"\n{result['benign_iterations']} benign iterations, "
          f"{result['attack_rounds']} attack rounds ({len(ATTACKS)} attacks each)\n")
    print(f"{'rule':<5} {'TP':>4} {'FN':>4} {'FP':>4} {'recall':>7} {'precision':>9}  description")
    for rule, s in result["rules"].items():
        recall = "-" if s["recall"] is None else f"{s['recall']:.2f}"
        precision = "-" if s["precision"] is None else f"{s['precision']:.2f}"
        print(f"{rule:<5} {s['tp']:>4} {s['fn']:>4} {s['fp']:>4} {recall:>7} {precision:>9}  {RULES[rule]}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--benign", type=int, default=20)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()

    result = measure(args.benign, args.rounds)
    print_table(result)
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(result, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
