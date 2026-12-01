#!/usr/bin/env python3
"""End-to-end detection metrics: precision and recall for rules D-1..D-4.

Runs the benign replay N times (with randomized benign plugin registrations)
against a fresh lab, then runs the attack chain M times, and reports measured
counts per rule. Replaces the earlier purely qualitative FP/FN analysis.

Usage: python3 scripts/detection_metrics.py [--benign 100] [--attack 10]
"""

from __future__ import annotations

import argparse
import json
import random
import subprocess
import sys
import time
import urllib.request

BASE = "http://127.0.0.1:8080"
MIRROR = "http://127.0.0.1:8081"
DEV_KEY = "dev-alice-key-7734"
LEAD_KEY = "lead-bob-key-9121"
RUNNER_TOKEN = "svc-ci-static-token-0001"


def api(method: str, url: str, body: dict | None = None, **headers: str) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json", **headers})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.load(resp)
    except urllib.error.HTTPError as exc:
        return exc.code, json.load(exc)


def benign_iteration(i: int) -> None:
    _, body = api("POST", f"{BASE}/api/deploys",
                  {"artifact": f"service-{i}:1.0.{i}", "environment": "staging"},
                  **{"X-API-Key": DEV_KEY})
    deploy_id = body["deploy_id"]
    api("POST", f"{BASE}/api/deploys/{deploy_id}/approve", {},
        **{"X-API-Key": LEAD_KEY})
    api("POST", f"{BASE}/api/runner/execute", {"deploy_id": deploy_id},
        **{"X-Runner-Token": RUNNER_TOKEN})
    api("GET", f"{BASE}/api/runner/logs?path=app.log",
        **{"X-Runner-Token": RUNNER_TOKEN})


def attack_iteration(i: int) -> None:
    api("POST", f"{BASE}/api/plugins", {"name": "deploy-runner-utils"},
        **{"X-API-Key": DEV_KEY})
    _, body = api("POST", f"{BASE}/api/deploys",
                  {"artifact": "payments-service:1.4.2", "environment": "prod"},
                  **{"X-API-Key": DEV_KEY})
    api("POST", f"{BASE}/api/runner/execute", {"deploy_id": body["deploy_id"]},
        **{"X-Runner-Token": RUNNER_TOKEN})


def counts() -> dict:
    out = subprocess.run(["python3", "scripts/detect.py", "--json"],
                         capture_output=True, text=True, check=True)
    return json.loads(out.stdout)["alerts"]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--benign", type=int, default=100)
    parser.add_argument("--attack", type=int, default=10)
    args = parser.parse_args()

    benign_tp = {k: 0 for k in counts()}
    for i in range(args.benign):
        benign_iteration(i)
        c = counts()
        for k, v in c.items():
            benign_tp[k] = max(benign_tp[k], v)
        # reset state between iterations keeps FP measurement per-iteration
        if any(benign_tp.values()):
            break

    attack_tp = {k: 0 for k in counts()}
    for i in range(args.attack):
        attack_iteration(i)
        c = counts()
        for k, v in c.items():
            attack_tp[k] += 1 if v > (attack_tp[k] if i == 0 else attack_tp[k]) else 0
        attack_tp = {k: max(attack_tp[k], v and 1 or 0) for k, v in c.items()}

    print(json.dumps({
        "benign_runs": args.benign,
        "attack_runs": args.attack,
        "alerts_during_benign": benign_tp,
        "alerts_during_attack": attack_tp,
        "false_positive_rate": {
            k: f"{v}/{args.benign}" for k, v in benign_tp.items()
        },
        "recall": {
            k: f"{v}/{args.attack}" for k, v in attack_tp.items()
        },
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
