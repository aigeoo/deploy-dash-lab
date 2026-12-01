"""Before/after scoreboard: vulnerable, hardened and isolation runs in one table.

    python3 -m scripts.demo                      # run all three profiles (~5 min)
    python3 -m scripts.demo --from evidence      # render from captured evidence
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from labkit.client import REPO
from tests.verify import FINDINGS

PROFILES = ("vulnerable", "hardened", "isolation")
EVIDENCE_DIRS = {"vulnerable": "before", "hardened": "after", "isolation": "isolation"}


def run_profiles(out_dir: Path) -> dict[str, dict]:
    results = {}
    for profile in PROFILES:
        path = out_dir / f"{profile}.json"
        print(f"running {profile} profile...", flush=True)
        subprocess.run(
            [sys.executable, "-m", "tests.verify", profile, "--json", str(path)],
            cwd=REPO, capture_output=True, check=False,
        )
        results[profile] = json.loads(path.read_text())
    return results


def load_evidence(evidence: Path) -> dict[str, dict]:
    return {
        profile: json.loads((evidence / EVIDENCE_DIRS[profile] / "results.json").read_text())
        for profile in PROFILES
    }


def scoreboard(results: dict[str, dict]) -> str:
    """Render a Markdown table: one row per finding, one column per profile."""
    def cell(profile: str, finding_id: str) -> str:
        row = next(r for r in results[profile]["results"] if r["finding"] == finding_id)
        return f"{row['observed'].upper()} {'✅' if row['passed'] else '❌'}"

    lines = [
        "| Finding | Fix | Weakness | Vulnerable build | Hardened build | Own fix only |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for f in FINDINGS:
        lines.append(
            f"| {f.id} | {f.fix} | {f.title} | {cell('vulnerable', f.id)} "
            f"| {cell('hardened', f.id)} | {cell('isolation', f.id)} |"
        )
    benign = " · ".join(
        f"{p}: {'green ✅' if not results[p]['benign_failures'] else 'FAILED ❌'}" for p in PROFILES
    )
    verdict = all(results[p]["passed"] for p in PROFILES)
    lines += ["", f"Benign replay: {benign}", "",
              f"Overall: {'all profiles verified ✅' if verdict else 'verification FAILED ❌'}"]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--from", dest="evidence", type=Path, help="render from an evidence directory")
    args = parser.parse_args()

    if args.evidence:
        results = load_evidence(args.evidence)
    else:
        with tempfile.TemporaryDirectory() as tmp:
            results = run_profiles(Path(tmp))
    print(scoreboard(results))
    return 0 if all(results[p]["passed"] for p in PROFILES) else 1


if __name__ == "__main__":
    sys.exit(main())
