"""Shared helpers for the proof-of-concept scripts.

Every PoC is a standalone Python script that runs against a lab which is
already up (`python3 poc/poc_a0x_*.py`). The harness treats the exit code as
the verdict: 0 means the weakness was exploited, non-zero means it was
blocked. Call `succeed()` or `blocked()` to set that verdict with a message.

This module is imported as `_poc` because the PoCs sit next to it in `poc/`.
It uses only the standard library and the fake seed identities an attacker
with a developer account would already hold; no lab code is imported.
"""

from __future__ import annotations

import json
import subprocess
import sys
import urllib.error
import urllib.request

DASHBOARD = "http://127.0.0.1:8080"
MIRROR = "http://127.0.0.1:8081"

# Fake seed identities (committed on purpose; see finding F-01).
DEV_KEY = "dev-alice-key-7734"
LEAD_KEY = "lead-bob-key-9121"
STATIC_RUNNER_TOKEN = "svc-ci-static-token-0001"
METADATA_TOKEN = "metadata-fake-token-0001"

PROD_PLUGIN_NAME = "deploy-runner-utils"


def banner(message: str) -> None:
    print(f"== {message}")


def call(
    method: str,
    url: str,
    *,
    json_body: dict | None = None,
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, object]:
    """Perform an HTTP request; return (status, parsed body).

    The body is a dict when the response is JSON, otherwise the raw text.
    Transport errors (a closed port, DNS failure) are returned as status 0.
    """
    all_headers = dict(headers or {})
    if json_body is not None:
        data = json.dumps(json_body).encode()
        all_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=all_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read()
    except urllib.error.URLError as exc:
        return 0, str(exc.reason)
    text = raw.decode(errors="replace")
    try:
        return status, json.loads(text)
    except json.JSONDecodeError:
        return status, text


def upload_to_mirror(name: str, blob: bytes) -> int:
    """Push a tarball to the mirror; return the HTTP status (0 on error)."""
    status, _ = call("PUT", f"{MIRROR}/upload/{name}", data=blob)
    print(f"mirror upload {name}: HTTP {status}")
    return status


def in_container(service: str, script: str) -> subprocess.CompletedProcess[str]:
    """Run a Python snippet inside a lab container."""
    return subprocess.run(
        ["docker", "compose", "exec", "-T", service, "python3", "-c", script],
        capture_output=True, text=True, check=False,
    )


def in_runner(script: str) -> subprocess.CompletedProcess[str]:
    """Run a Python snippet inside the runner container (an attacker plugin)."""
    return in_container("runner", script)


def audit_event_types() -> list[str]:
    """Return the event types currently in the dashboard audit log, in order."""
    script = (
        "import json, sqlite3;"
        "c = sqlite3.connect('file:/var/lib/dashboard/app.db?mode=ro', uri=True);"
        "print(json.dumps([r[0] for r in c.execute('SELECT event_type FROM audit_log ORDER BY id')]))"
    )
    return json.loads(in_container("dashboard", script).stdout)


def succeed(message: str) -> None:
    """Report the weakness as exploited and exit 0 (the vulnerable verdict)."""
    print(f"SUCCESS: {message}")
    sys.exit(0)


def blocked(message: str) -> None:
    """Report the weakness as blocked and exit 1 (the hardened verdict)."""
    print(f"BLOCKED: {message}")
    sys.exit(1)
