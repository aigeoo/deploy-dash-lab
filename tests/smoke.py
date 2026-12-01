"""Smoke check: the lab is up and its core services answer, in any profile.

    python3 -m tests.smoke
"""

from __future__ import annotations

import sys

from labkit.client import DASHBOARD, LEAD_KEY, MIRROR, active_fixes, request, runner_token


def main() -> int:
    checks = {
        "dashboard healthz": lambda: request("GET", f"{DASHBOARD}/healthz"),
        "mirror healthz": lambda: request("GET", f"{MIRROR}/healthz"),
        "prod plugin resolves": lambda: request(
            "GET", f"{DASHBOARD}/api/runner/resolve/deploy-runner-utils",
            headers={"X-Runner-Token": runner_token()},
        ),
        "vault readable by lead": lambda: request(
            "GET", f"{DASHBOARD}/api/vault", headers={"X-API-Key": LEAD_KEY}
        ),
    }
    failed = False
    for label, check in checks.items():
        try:
            check()
            print(f"ok   {label}")
        except Exception as exc:
            failed = True
            print(f"FAIL {label}: {exc}")
    if not failed:
        print(f"profile fixes: {','.join(sorted(active_fixes())) or 'none'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
