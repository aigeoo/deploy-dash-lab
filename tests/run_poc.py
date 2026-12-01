#!/usr/bin/env python3
"""Run a single PoC and normalize its exit code (0 = exploit worked)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def main() -> int:
    poc = sys.argv[1]
    proc = subprocess.run(
        ["bash", poc] if poc.endswith(".sh") else ["python3", poc],
        cwd=REPO, capture_output=True, text=True, timeout=120,
    )
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
