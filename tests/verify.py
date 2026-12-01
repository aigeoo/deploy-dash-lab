"""Verification harness: the same scenario before and after remediation.

Profiles (each starts the lab from a clean state):

  vulnerable  no fixes      benign replay passes, every PoC succeeds
  hardened    all fixes     benign replay passes, every PoC is blocked
  isolation   one fix each  benign replay passes, and the finding's PoC is
                            blocked with *only its own fix* active, which
                            proves which control stops it

Usage:
    python3 -m tests.verify vulnerable|hardened|isolation [--json PATH] [--log-dir DIR]
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

from labkit import lab
from labkit.client import REPO


@dataclass(frozen=True)
class Finding:
    id: str
    fix: str
    title: str
    poc: str


FINDINGS: tuple[Finding, ...] = (
    Finding("F-01", "A07", "static runner token", "poc/poc_a07_auth.sh"),
    Finding("F-02", "A02", "ECB vault blob, key in image", "poc/poc_a02_crypto.py"),
    Finding("F-03", "A01", "plugin name shadowing", "poc/poc_a01_access_control.sh"),
    Finding("F-04", "A08", "unsigned tarball swap", "poc/poc_a08_integrity.sh"),
    Finding("F-05", "A06", "Zip-Slip extraction", "poc/poc_a06_component.sh"),
    Finding("F-06", "A05", "Docker socket + debug endpoint", "poc/poc_a05_misconfig.sh"),
    Finding("F-07", "A03", "shell injection in log path", "poc/poc_a03_injection.py"),
    Finding("F-08", "A04", "stale-approval rescue", "poc/poc_a04_design.py"),
    Finding("F-09", "A10", "runner reaches metadata service", "poc/poc_a10_ssrf.py"),
    Finding("F-10", "A09", "chain leaves no audit trail", "poc/poc_a09_logging.py"),
)


@dataclass
class Row:
    profile: str
    finding: str
    fix: str
    title: str
    fixes_active: str
    expected: str
    observed: str
    passed: bool
    evidence: str


def sanitize(output: str) -> str:
    """Strip host-specific paths so captured evidence is portable and private."""
    return output.replace(str(REPO), ".").replace(str(Path.home()), "~")


def run(cmd: list[str]) -> tuple[bool, str]:
    proc = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True, timeout=300)
    return proc.returncode == 0, sanitize(proc.stdout + proc.stderr)


def run_poc(finding: Finding) -> tuple[bool, str]:
    interpreter = "bash" if finding.poc.endswith(".sh") else "python3"
    return run([interpreter, finding.poc])


def last_line(output: str) -> str:
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    return lines[-1][:160] if lines else "(no output)"


class Harness:
    def __init__(self, log_dir: Path | None):
        self.log_dir = log_dir
        self.rows: list[Row] = []
        self.benign_failures: list[str] = []

    def save(self, name: str, output: str) -> None:
        if self.log_dir:
            self.log_dir.mkdir(parents=True, exist_ok=True)
            (self.log_dir / f"{name}.txt").write_text(output)

    def benign(self, label: str) -> None:
        ok, output = run([sys.executable, "-m", "benign.replay"])
        self.save(f"benign-{label}", output)
        print(f"  benign replay ({label}): {'ok' if ok else 'FAILED'}")
        if not ok:
            self.benign_failures.append(label)
            print("    " + output.replace("\n", "\n    "))

    def check(self, profile: str, finding: Finding, fixes: str, expect_exploited: bool) -> None:
        exploited, output = run_poc(finding)
        self.save(f"{profile}-{finding.id}", output)
        row = Row(
            profile=profile, finding=finding.id, fix=finding.fix, title=finding.title,
            fixes_active=fixes,
            expected="exploited" if expect_exploited else "blocked",
            observed="exploited" if exploited else "blocked",
            passed=exploited == expect_exploited,
            evidence=last_line(output),
        )
        self.rows.append(row)
        mark = "PASS" if row.passed else "FAIL"
        print(f"  [{mark}] {finding.id} {finding.fix} {finding.title:<32} {row.observed:<9} | {row.evidence}")

    def profile_all(self, profile: str, fixes: str, expect_exploited: bool) -> None:
        print(f"== {profile}: LAB_FIXES={fixes}")
        lab.up(fixes)
        self.benign(profile)
        for finding in FINDINGS:
            self.check(profile, finding, fixes, expect_exploited)

    def profile_isolation(self) -> None:
        print("== isolation: one fix at a time")
        for finding in FINDINGS:
            lab.up(finding.fix)
            self.benign(f"isolation-{finding.fix}")
            self.check("isolation", finding, finding.fix, expect_exploited=False)

    @property
    def passed(self) -> bool:
        return not self.benign_failures and all(row.passed for row in self.rows)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("profile", choices=("vulnerable", "hardened", "isolation"))
    parser.add_argument("--json", type=Path, help="write results as JSON")
    parser.add_argument("--log-dir", type=Path, help="save every PoC and replay output")
    args = parser.parse_args()

    harness = Harness(args.log_dir)
    if args.profile == "vulnerable":
        harness.profile_all("vulnerable", "none", expect_exploited=True)
    elif args.profile == "hardened":
        harness.profile_all("hardened", "all", expect_exploited=False)
    else:
        harness.profile_isolation()

    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps({
            "profile": args.profile,
            "passed": harness.passed,
            "benign_failures": harness.benign_failures,
            "results": [asdict(row) for row in harness.rows],
        }, indent=2) + "\n")

    failed = sum(not row.passed for row in harness.rows)
    if harness.passed:
        print(f"RESULT: {args.profile} verified ({len(harness.rows)} checks, benign replay green)")
        return 0
    print(f"RESULT: {args.profile} FAILED ({failed} PoC check(s), "
          f"benign failures: {harness.benign_failures or 'none'})")
    return 1


if __name__ == "__main__":
    sys.exit(main())
