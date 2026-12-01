"""Regenerate everything under evidence/ from clean lab runs.

    python3 -m scripts.capture_evidence     # ~8 minutes

Layout:
    evidence/before/      vulnerable build: verify output, PoC logs, audit, service logs
    evidence/after/       hardened build: same artefacts
    evidence/isolation/   one fix at a time: which control blocks which PoC
    evidence/detection/   detection-only metrics (precision / recall per rule)
    evidence/SUMMARY.md   scoreboard rendered from the three result files
"""

from __future__ import annotations

import datetime
import json
import shutil
import subprocess
import sys
from pathlib import Path

from labkit.client import REPO, compose, db_rows
from scripts.demo import EVIDENCE_DIRS, load_evidence, scoreboard
from tests.verify import sanitize

EVIDENCE = REPO / "evidence"
# The runner container only idles; deploy output is captured by the benign
# replay logs (runner.py runs through `docker compose exec`).
SERVICES = ("dashboard", "mirror", "metadata")


def run_logged(args: list[str], log_file: Path) -> None:
    print(f"$ {' '.join(args)}", flush=True)
    proc = subprocess.run(args, cwd=REPO, capture_output=True, text=True)
    log_file.write_text(sanitize(proc.stdout + proc.stderr))
    print(proc.stdout.splitlines()[-1] if proc.stdout.strip() else "(no output)")


def dump_lab_state(out: Path) -> None:
    """Snapshot audit log, deploy table and service logs of the running lab."""
    (out / "audit_log.jsonl").write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n"
                for row in db_rows("SELECT * FROM audit_log ORDER BY id"))
    )
    (out / "deploys.jsonl").write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n"
                for row in db_rows("SELECT * FROM deploys ORDER BY id"))
    )
    logs = out / "service-logs"
    logs.mkdir(exist_ok=True)
    for service in SERVICES:
        text = compose("logs", "--no-color", "--no-log-prefix", service, check=False).stdout
        (logs / f"{service}.log").write_text(text)
    detect = subprocess.run(
        [sys.executable, "-m", "scripts.detect"], cwd=REPO, capture_output=True, text=True
    )
    (out / "detection.txt").write_text(detect.stdout + detect.stderr)


def main() -> int:
    for profile, dirname in EVIDENCE_DIRS.items():
        out = EVIDENCE / dirname
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir(parents=True)
        run_logged(
            [sys.executable, "-m", "tests.verify", profile,
             "--json", str(out / "results.json"), "--log-dir", str(out / "logs")],
            out / "verify_output.txt",
        )
        if profile != "isolation":
            dump_lab_state(out)

    detection = EVIDENCE / "detection"
    shutil.rmtree(detection, ignore_errors=True)
    detection.mkdir(parents=True)
    run_logged(
        [sys.executable, "-m", "scripts.detection_metrics", "--json", str(detection / "metrics.json")],
        detection / "metrics.txt",
    )
    dump_lab_state(detection)

    commit = subprocess.run(
        ["git", "rev-parse", "--short", "HEAD"], cwd=REPO, capture_output=True, text=True
    ).stdout.strip()
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    summary = (
        "# Evidence summary\n\n"
        f"Captured {stamp} from commit `{commit}` with `make evidence`.\n\n"
        f"{scoreboard(load_evidence(EVIDENCE))}\n\n"
        "Detection metrics: see `detection/metrics.txt`.\n"
    )
    (EVIDENCE / "SUMMARY.md").write_text(summary)
    print(summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
