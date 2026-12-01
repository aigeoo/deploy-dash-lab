"""Build runner.

Executes deploys by downloading a plugin tarball from the internal mirror and
running its hook. Contains the runner-side halves of the seeded flaws:

- VULN(A06): path-traversal (Zip-Slip) extraction of plugin tarballs.
- VULN(A05): the container runs with the host Docker socket mounted, so the
  traversal write into /var/run/... or a mounted path escalates to the host.
"""

from __future__ import annotations

import hashlib
import os
import pathlib
import subprocess
import sys
import tarfile
import time
import urllib.request

DASHBOARD_URL = os.environ.get("DASHBOARD_URL", "http://dashboard:8080")
MIRROR_URL = os.environ.get("MIRROR_URL", "http://mirror:8081")
SERVICE_TOKEN = os.environ.get("RUNNER_SERVICE_TOKEN", "svc-ci-static-token-0001")
PLUGIN_DIR = pathlib.Path("/tmp/plugins")


def log(msg: str) -> None:
    print(f"[runner] {msg}", flush=True)


def runner_get(path: str) -> dict:
    req = urllib.request.Request(
        f"{DASHBOARD_URL}{path}", headers={"X-Runner-Token": SERVICE_TOKEN}
    )
    import json

    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.load(resp)


def download_plugin(mirror_path: str) -> pathlib.Path:
    # VULN(A08): fetched over plain HTTP with no checksum verification against
    # a registry-published digest.
    url = f"{MIRROR_URL}/fetch?path={mirror_path}"
    log(f"fetching plugin from {url}")
    with urllib.request.urlopen(url, timeout=10) as resp:
        blob = resp.read()
    PLUGIN_DIR.mkdir(parents=True, exist_ok=True)
    target = PLUGIN_DIR / pathlib.Path(mirror_path).name
    target.write_bytes(blob)
    log(f"downloaded {len(blob)} bytes -> {target}")
    return target


def extract_plugin(tarball: pathlib.Path, dest: pathlib.Path) -> list[str]:
    """Extract a plugin tarball.

    VULN(A06): member names are trusted. A member named
    `../../.ssh/authorized_keys`-style path (here: `../../../host-pwned` is
    what the PoC uses, landing inside a bind-mounted path) is written outside
    `dest`. This is the classic Zip-Slip flaw; the real-world equivalent is
    CVE-2024-xxxx-class archive traversal in unpack helpers.
    """
    dest.mkdir(parents=True, exist_ok=True)
    extracted: list[str] = []
    with tarfile.open(tarball, "r:gz") as tar:
        for member in tar.getmembers():
            # VULN(A06): no validation of member.name against dest.
            target = dest / member.name
            if member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                with tar.extractfile(member) as src, open(target, "wb") as out:
                    out.write(src.read())
            elif member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            extracted.append(member.name)
    log(f"extracted {len(extracted)} members into {dest}")
    return extracted


def execute_plugin_hook(plugin_name: str) -> int:
    hook = PLUGIN_DIR / plugin_name / "hook.sh"
    if hook.exists():
        log(f"executing hook {hook}")
        return subprocess.run(["bash", str(hook)], check=False).returncode
    log(f"no hook for {plugin_name}")
    return 0


def run_deploy(deploy_id: int, artifact: str) -> int:
    prep = runner_get(f"/api/runner/resolve/{artifact}")
    plugin_name = prep["plugin"]
    tarball = download_plugin(f"/plugins/{plugin_name}.tar.gz")
    extract_plugin(tarball, PLUGIN_DIR / plugin_name)
    rc = execute_plugin_hook(plugin_name)

    # Tell the dashboard the deploy ran.
    import json

    req = urllib.request.Request(
        f"{DASHBOARD_URL}/api/runner/execute",
        data=json.dumps({"deploy_id": deploy_id}).encode(),
        headers={"X-Runner-Token": SERVICE_TOKEN, "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        body = json.load(resp)
    log(f"dashboard acknowledged: {body}")
    return rc


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("usage: runner.py <deploy_id> <artifact>", file=sys.stderr)
        raise SystemExit(2)
    deploy_id = int(sys.argv[1])
    artifact = sys.argv[2]
    log(f"starting deploy {deploy_id} artifact={artifact}")
    code = run_deploy(deploy_id, artifact)
    log(f"deploy finished rc={code}")
    raise SystemExit(0 if code == 0 else 1)
