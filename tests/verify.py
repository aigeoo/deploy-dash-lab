#!/usr/bin/env python3
"""Verification harness.

Runs the benign replay plus every PoC and asserts the outcomes expected for
the selected profile:

- vulnerable: benign replay succeeds AND every PoC succeeds (each weakness is
  exploitable exactly as documented in docs/findings.md).
- hardened:   benign replay still succeeds AND every PoC fails (each weakness
  is closed) - the "expected legitimate behaviour" clause of the challenge.

Usage:
    python3 tests/verify.py --profile vulnerable
    python3 tests/verify.py --profile hardened
"""

from __future__ import annotations

import argparse
import pathlib
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent

POCS: list[tuple[str, list[str]]] = [
    ("A07 auth failures (static runner token)", ["bash", "poc/poc_a07_auth.sh"]),
    ("A02 crypto failures (ECB vault blob)", ["python3", "poc/poc_a02_crypto.py"]),
    ("A01 access control (plugin shadowing)", ["bash", "poc/poc_a01_access_control.sh"]),
    ("A08 integrity (unsigned tarball swap)", ["bash", "poc/poc_a08_integrity.sh"]),
    ("A06 vulnerable component (Zip-Slip escape)", ["bash", "poc/poc_a06_component.sh"]),
    ("A05 misconfiguration (docker socket mount)", ["bash", "poc/poc_a05_misconfig.sh"]),
    ("A03 injection (log path shell injection)", ["python3", "poc/poc_a03_injection.py"]),
    ("A04 insecure design (stale-approval rescue)", ["python3", "poc/poc_a04_design.py"]),
    ("A10 SSRF (runner to metadata service)", ["python3", "poc/poc_a10_ssrf.py"]),
    ("A09 logging failures (chain leaves no trail)", ["python3", "poc/poc_a09_logging.py"]),
]


def run(cmd: list[str]) -> tuple[bool, str]:
    proc = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True)
    return proc.returncode == 0, (proc.stdout + proc.stderr)[-2000:]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=("vulnerable", "hardened"), required=True)
    args = parser.parse_args()

    print(f"== benign replay (must pass on {args.profile} build) ==")
    ok, out = run(["bash", "benign/replay.sh"])
    print(out)
    if not ok:
        print("FAIL: benign replay broke - legitimate behaviour is not preserved")
        return 1

    failures = 0
    for label, cmd in POCS:
        ok, out = run(cmd)
        exploit_works = ok
        expected = (
            exploit_works if args.profile == "vulnerable" else not exploit_works
        )
        verdict = "PASS" if expected else "FAIL"
        print(f"[{verdict}] {label}: poc {'succeeded' if exploit_works else 'blocked'}")
        if not expected:
            failures += 1
            print(out)
        elif args.profile == "hardened":
            # On the hardened build a blocked PoC is expected; show evidence.
            print(f"       evidence: {out.strip().splitlines()[-1] if out.strip() else '(no output)'}")

    if failures:
        print(f"{failures} verification failure(s)")
        return 1
    print(f"All verifications passed for profile: {args.profile}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
