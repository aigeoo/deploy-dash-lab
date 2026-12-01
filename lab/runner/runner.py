"""Build runner (lab service).

Executes an approved deploy: resolves the pipeline's build plugin through the
dashboard, downloads it from the mirror, verifies and extracts it, runs its
``hook.sh`` and reports the deploy as executed.

Usage (inside the runner container):
    python3 runner.py <deploy_id>

Exit codes: 0 success, 2 usage, 3 integrity failure, 4 unsafe archive,
5 hook failed, 6 dashboard rejected the execution.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tarfile
import urllib.error
import urllib.request

from labconfig import fixed, secret

DASHBOARD_URL = os.environ.get("DASHBOARD_URL", "http://dashboard:8080")
MIRROR_URL = os.environ.get("MIRROR_URL", "http://mirror:8081")
STATIC_RUNNER_TOKEN = os.environ.get("RUNNER_SERVICE_TOKEN", "")
NODE_KEY = secret("RUNNER_NODE_KEY", required_by="A07")
MIRROR_TOKEN = secret("MIRROR_TOKEN", required_by="A08")

# The pipeline references its build plugin by bare name; the dashboard
# resolves it at run time (see F-03).
PIPELINE_PLUGIN = "deploy-runner-utils"
WORK_DIR = pathlib.Path("/tmp/plugins")
HOOK_TIMEOUT = 60


class UnsafeArchive(Exception):
    """A plugin tarball member would escape the extraction directory."""


def log(message: str) -> None:
    print(f"[runner] {message}", flush=True)


def http_json(url: str, *, token: str = "", body: dict | None = None) -> dict:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-Runner-Token"] = token
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.load(resp)


def runner_token() -> str:
    """F-01 fix: exchange the node key for a short-lived token."""
    if not fixed("A07"):
        return STATIC_RUNNER_TOKEN
    return http_json(f"{DASHBOARD_URL}/api/auth/token", body={"node_key": NODE_KEY})["token"]


def download_plugin(mirror_path: str) -> tuple[pathlib.Path, str]:
    """Download a tarball from the mirror; return its local path and SHA-256."""
    headers = {"X-Mirror-Token": MIRROR_TOKEN} if MIRROR_TOKEN else {}
    req = urllib.request.Request(f"{MIRROR_URL}/fetch?path={mirror_path}", headers=headers)
    with urllib.request.urlopen(req, timeout=10) as resp:
        blob = resp.read()
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    target = WORK_DIR / pathlib.Path(mirror_path).name
    target.write_bytes(blob)
    log(f"downloaded {len(blob)} bytes from {mirror_path}")
    return target, hashlib.sha256(blob).hexdigest()


def check_member(member: tarfile.TarInfo, dest: pathlib.Path) -> None:
    if not (member.isfile() or member.isdir()):
        raise UnsafeArchive(f"unsupported member type: {member.name!r}")
    if not (dest / member.name).resolve().is_relative_to(dest):
        raise UnsafeArchive(f"path traversal in member {member.name!r}")


def extract_plugin(tarball: pathlib.Path, dest: pathlib.Path) -> list[str]:
    """Extract a plugin tarball into ``dest`` and return the member names.

    Vulnerable: member names are trusted, so ``../`` entries are written
    outside ``dest`` (F-05, Zip-Slip). Fixed: every member is validated and
    extraction uses tarfile's ``data`` filter.
    """
    dest.mkdir(parents=True, exist_ok=True)
    dest = dest.resolve()
    with tarfile.open(tarball, "r:gz") as tar:
        members = tar.getmembers()
        if fixed("A06"):
            for member in members:
                check_member(member, dest)
            tar.extractall(dest, members=members, filter="data")
        else:
            for member in members:
                target = dest / member.name
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                elif member.isfile():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with tar.extractfile(member) as src:
                        target.write_bytes(src.read())
    log(f"extracted {len(members)} members into {dest}")
    return [member.name for member in members]


def run_hook(hook: pathlib.Path) -> int:
    if not hook.is_file():
        log(f"no hook at {hook}")
        return 0
    log(f"running {hook}")
    return subprocess.run(["bash", str(hook)], check=False, timeout=HOOK_TIMEOUT).returncode


def run_deploy(deploy_id: int) -> int:
    token = runner_token()
    plugin = http_json(f"{DASHBOARD_URL}/api/runner/resolve/{PIPELINE_PLUGIN}", token=token)["plugin"]
    log(f"deploy {deploy_id}: plugin {plugin['name']} (owner {plugin['owner_team']})")

    tarball, digest = download_plugin(plugin["mirror_path"])
    if fixed("A08"):
        if not hmac.compare_digest(digest, plugin["sha256"]):
            log(f"digest mismatch: pinned {plugin['sha256'][:12]}, got {digest[:12]}")
            return 3
        log(f"digest verified {digest[:12]}")

    workdir = WORK_DIR / f"deploy-{deploy_id}"
    shutil.rmtree(workdir, ignore_errors=True)
    try:
        extract_plugin(tarball, workdir)
    except UnsafeArchive as exc:
        log(f"refusing plugin: {exc}")
        return 4

    hook_rc = run_hook(workdir / plugin["name"].rsplit("/", 1)[-1] / "hook.sh")
    if hook_rc != 0:
        log(f"hook failed rc={hook_rc}")
        return 5

    try:
        result = http_json(
            f"{DASHBOARD_URL}/api/runner/execute", token=token, body={"deploy_id": deploy_id}
        )
    except urllib.error.HTTPError as exc:
        log(f"dashboard rejected execution: HTTP {exc.code}")
        return 6
    log(f"dashboard acknowledged: {result}")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) != 2 or not argv[1].isdigit():
        print("usage: runner.py <deploy_id>", file=sys.stderr)
        return 2
    return run_deploy(int(argv[1]))


if __name__ == "__main__":
    sys.exit(main(sys.argv))
