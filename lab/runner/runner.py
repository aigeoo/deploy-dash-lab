"""Build runner.

Downloads a plugin tarball from the mirror, verifies its integrity, extracts
it and runs its hook. Behaviour is controlled by HARDENED / HARDENED_SKIP so
each finding's fix can be exercised (or isolated) independently.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import pathlib
import subprocess
import sys
import tarfile
import urllib.error
import urllib.request

DASHBOARD_URL = os.environ.get("DASHBOARD_URL", "http://dashboard:8080")
MIRROR_URL = os.environ.get("MIRROR_URL", "http://mirror:8081")
SERVICE_TOKEN = os.environ.get("RUNNER_SERVICE_TOKEN", "svc-ci-static-token-0001")
NODE_KEY = os.environ.get("RUNNER_NODE_KEY", "")
MIRROR_TOKEN = os.environ.get("MIRROR_TOKEN", "")

HARDENED = os.environ.get("HARDENED") == "1"
HARDENED_SKIP = {s for s in os.environ.get("HARDENED_SKIP", "").split(",") if s}
PLUGIN_DIR = pathlib.Path("/tmp/plugins")


def log(msg: str) -> None:
    print(f"[runner] {msg}", flush=True)


def hardened(fix_id: str) -> bool:
    return HARDENED and fix_id not in HARDENED_SKIP


def runner_token() -> str:
    if not hardened("A07"):
        return SERVICE_TOKEN
    req = urllib.request.Request(
        f"{DASHBOARD_URL}/api/auth/token",
        data=json.dumps({"node_key": NODE_KEY}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.load(resp)["token"]


def api_headers(token: str) -> dict:
    return {"X-Runner-Token": token, "Content-Type": "application/json"}


def download_plugin(mirror_path: str) -> tuple[pathlib.Path, str]:
    headers = {}
    if hardened("A08"):
        headers["X-Mirror-Token"] = MIRROR_TOKEN
    url = f"{MIRROR_URL}/fetch?path={mirror_path}"
    log(f"fetching plugin from {url}")
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=10) as resp:
        blob = resp.read()
    PLUGIN_DIR.mkdir(parents=True, exist_ok=True)
    target = PLUGIN_DIR / pathlib.Path(mirror_path).name
    target.write_bytes(blob)
    log(f"downloaded {len(blob)} bytes -> {target}")
    return target, hashlib.sha256(blob).hexdigest()


def extract_plugin(tarball: pathlib.Path, dest: pathlib.Path) -> list[str]:
    dest.mkdir(parents=True, exist_ok=True)
    extracted: list[str] = []
    with tarfile.open(tarball, "r:gz") as tar:
        for member in tar.getmembers():
            if hardened("A06"):
                resolved = (dest / member.name).resolve()
                if not str(resolved).startswith(str(dest.resolve()) + os.sep):
                    log(f"rejected traversal member {member.name!r}")
                    raise ValueError(f"path traversal in member {member.name!r}")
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


def fetch_plugin_record(name: str, token: str) -> dict:
    req = urllib.request.Request(
        f"{DASHBOARD_URL}/api/runner/resolve/{name}", headers=api_headers(token)
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.load(resp)


def run_deploy(deploy_id: int, artifact: str) -> int:
    token = runner_token()
    prep = fetch_plugin_record(artifact, token)
    plugin_name = prep["plugin"]
    tarball, actual_sha = download_plugin(prep["mirror_path"])

    expected_sha = prep.get("sha256")
    if hardened("A08") and expected_sha:
        if not hmac.compare_digest(actual_sha, expected_sha):
            log(
                f"digest mismatch: expected {expected_sha}, got {actual_sha};"
                " aborting deploy"
            )
            return 3
        log(f"digest verified: {actual_sha[:12]}")
    extract_plugin(tarball, PLUGIN_DIR / plugin_name)
    rc = execute_plugin_hook(plugin_name)

    req = urllib.request.Request(
        f"{DASHBOARD_URL}/api/runner/execute",
        data=json.dumps({"deploy_id": deploy_id}).encode(),
        headers=api_headers(token),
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
