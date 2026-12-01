#!/usr/bin/env python3
"""End-to-end smoke check: lab is up, healthy, and benign flow works.

Run after `make lab-up` before touching any PoC. Exits non-zero on any
problem so CI or a reviewer can gate on it.
"""

from __future__ import annotations

import json
import sys
import urllib.request

BASE = "http://127.0.0.1:8080"


def check(label: str, fn) -> None:
    try:
        fn()
    except Exception as exc:  # noqa: BLE001 - smoke check reports everything
        print(f"FAIL {label}: {exc}")
        sys.exit(1)
    print(f"ok   {label}")


def healthz() -> None:
    with urllib.request.urlopen(f"{BASE}/healthz", timeout=5) as r:
        assert json.load(r)["status"] == "ok"


def benign_plugins() -> None:
    req = urllib.request.Request(
        f"{BASE}/api/runner/resolve/deploy-runner-utils",
        headers={"X-Runner-Token": "svc-ci-static-token-0001"},
    )
    with urllib.request.urlopen(req, timeout=5) as r:
        body = json.load(r)
    assert body["plugin"]["owner_team"] == "seed", (
        f"unexpected plugin owner: {body['plugin']['owner_team']}"
    )


def benign_vault() -> None:
    req = urllib.request.Request(
        f"{BASE}/api/vault", headers={"X-API-Key": "lead-bob-key-9121"}
    )
    with urllib.request.urlopen(req, timeout=5) as r:
        assert "blob" in json.load(r)


if __name__ == "__main__":
    check("dashboard healthz", healthz)
    check("seed plugin resolves", benign_plugins)
    check("vault endpoint reachable", benign_vault)
    print("smoke check passed")
