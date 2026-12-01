"""Benign replay: the legitimate workflows every lab profile must keep working.

Each step asserts the HTTP status and the expected result; any deviation exits
non-zero. Run against a lab that is already up:

    python3 -m benign.replay
"""

from __future__ import annotations

import hashlib
import io
import sys
import tarfile
import time
from collections.abc import Callable

from labkit.client import (
    DASHBOARD,
    DEV_KEY,
    LEAD_KEY,
    MIRROR,
    compose,
    mirror_headers,
    request,
    runner_token,
)

TEAM_PLUGIN = "platform/build-notifier"


def propose_and_approve(artifact: str = "payments-service:1.4.3") -> int:
    deploy = request(
        "POST", f"{DASHBOARD}/api/deploys",
        json_body={"artifact": artifact, "environment": "staging"},
        headers={"X-API-Key": DEV_KEY},
    )
    deploy_id = deploy["deploy_id"]
    request("POST", f"{DASHBOARD}/api/deploys/{deploy_id}/approve", headers={"X-API-Key": LEAD_KEY})
    return deploy_id


def step_deploy_end_to_end() -> str:
    """Developer proposes, lead approves, the runner really executes it."""
    deploy_id = propose_and_approve()
    run = compose("exec", "-T", "runner", "python3", "runner.py", str(deploy_id), check=False)
    if run.returncode != 0:
        raise AssertionError(f"runner exited {run.returncode}:\n{run.stdout}{run.stderr}")
    status = request(
        "GET", f"{DASHBOARD}/api/deploys/{deploy_id}", headers={"X-API-Key": DEV_KEY}
    )["deploy"]["status"]
    if status != "executed":
        raise AssertionError(f"deploy {deploy_id} status is {status!r}")
    if "standard pre-deploy checks" not in run.stdout:
        raise AssertionError("the prod plugin's hook did not run")
    trace = [line.removeprefix("[runner] ") for line in run.stdout.splitlines()
             if "plugin " in line or "digest" in line]
    return f"deploy {deploy_id} executed by runner; " + "; ".join(trace)


def step_tail_build_log() -> str:
    body = request(
        "GET", f"{DASHBOARD}/api/runner/logs?path=app.log",
        headers={"X-Runner-Token": runner_token()},
    )
    if "audit deploy." not in body["log"]:
        raise AssertionError("build log does not contain recent deploy activity")
    return f"runner read {len(body['log'])} bytes of app.log"


def step_read_vault() -> str:
    body = request("GET", f"{DASHBOARD}/api/vault", headers={"X-API-Key": LEAD_KEY})
    return f"lead read vault blob ({body['cipher']})"


def build_plugin_tarball(version: str) -> bytes:
    hook = f"#!/usr/bin/env bash\necho 'build-notifier {version}'\n".encode()
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        info = tarfile.TarInfo("build-notifier/hook.sh")
        info.size, info.mode = len(hook), 0o755
        tar.addfile(info, io.BytesIO(hook))
    return buffer.getvalue()


def step_publish_team_plugin(version: str | None = None) -> str:
    """The platform team publishes a new version of its own plugin."""
    blob = build_plugin_tarball(version or str(time.time_ns()))
    request(
        "PUT", f"{MIRROR}/upload/{TEAM_PLUGIN}.tar.gz", data=blob, headers=mirror_headers()
    )
    body = request(
        "POST", f"{DASHBOARD}/api/plugins",
        json_body={"name": TEAM_PLUGIN}, headers={"X-API-Key": LEAD_KEY},
    )
    if body["sha256"] != hashlib.sha256(blob).hexdigest():
        raise AssertionError("registered digest does not match the published tarball")
    return f"platform published {TEAM_PLUGIN} sha256={body['sha256'][:12]}"


def step_resolve_prod_plugin() -> str:
    plugin = request(
        "GET", f"{DASHBOARD}/api/runner/resolve/deploy-runner-utils",
        headers={"X-Runner-Token": runner_token()},
    )["plugin"]
    if plugin["owner_team"] != "platform":
        raise AssertionError(f"prod plugin owned by {plugin['owner_team']!r}")
    return f"deploy-runner-utils resolves to {plugin['name']} (owner platform)"


STEPS: list[tuple[str, Callable[[], str]]] = [
    ("deploy end to end", step_deploy_end_to_end),
    ("tail build log", step_tail_build_log),
    ("read vault", step_read_vault),
    ("publish team plugin", step_publish_team_plugin),
    ("resolve prod plugin", step_resolve_prod_plugin),
]


def main() -> int:
    failures = 0
    for label, step in STEPS:
        try:
            print(f"ok   {label}: {step()}")
        except Exception as exc:  # report every failing step, not just the first
            failures += 1
            print(f"FAIL {label}: {exc}")
    print("benign replay passed" if not failures else f"benign replay FAILED ({failures} step(s))")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
