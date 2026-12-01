"""HTTP and docker-compose helpers for talking to the running lab."""

from __future__ import annotations

import json
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DASHBOARD = "http://127.0.0.1:8080"
MIRROR = "http://127.0.0.1:8081"

# Fake seed identities (see README "Seed identities").
DEV_KEY = "dev-alice-key-7734"
LEAD_KEY = "lead-bob-key-9121"
STATIC_RUNNER_TOKEN = "svc-ci-static-token-0001"


@dataclass
class Response:
    status: int
    body: dict

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300


class ApiError(RuntimeError):
    def __init__(self, method: str, url: str, response: Response):
        super().__init__(f"{method} {url} -> HTTP {response.status}: {response.body}")
        self.response = response


def call(
    method: str,
    url: str,
    *,
    json_body: dict | None = None,
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> Response:
    """Perform a request and return the status and decoded JSON body."""
    all_headers = dict(headers or {})
    if json_body is not None:
        data = json.dumps(json_body).encode()
        all_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=all_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read()
    try:
        body = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        body = {"raw": raw.decode(errors="replace")[:200]}
    return Response(status, body)


def request(method: str, url: str, **kwargs) -> dict:
    """Like ``call`` but raise ``ApiError`` on any non-2xx response."""
    response = call(method, url, **kwargs)
    if not response.ok:
        raise ApiError(method, url, response)
    return response.body


def env_file() -> dict[str, str]:
    """Parse the git-ignored .env file (empty if it does not exist)."""
    path = REPO / ".env"
    if not path.exists():
        return {}
    pairs = (line.split("=", 1) for line in path.read_text().splitlines() if "=" in line)
    return {key.strip(): value.strip() for key, value in pairs if not key.startswith("#")}


def active_fixes() -> set[str]:
    return set(request("GET", f"{DASHBOARD}/healthz")["fixes"])


def runner_token() -> str:
    """Obtain a runner credential the way a legitimate runner would."""
    if "A07" not in active_fixes():
        return STATIC_RUNNER_TOKEN
    node_key = env_file().get("RUNNER_NODE_KEY", "")
    return request("POST", f"{DASHBOARD}/api/auth/token", json_body={"node_key": node_key})["token"]


def mirror_headers() -> dict[str, str]:
    token = env_file().get("MIRROR_TOKEN", "")
    return {"X-Mirror-Token": token} if token else {}


def compose(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", "compose", *args], cwd=REPO, capture_output=True, text=True, check=check
    )


def db_rows(sql: str) -> list[dict]:
    """Run a read-only query against the dashboard database inside its container."""
    script = (
        "import json, sqlite3, sys;"
        "c = sqlite3.connect('file:/var/lib/dashboard/app.db?mode=ro', uri=True);"
        "c.row_factory = sqlite3.Row;"
        "print(json.dumps([dict(r) for r in c.execute(sys.argv[1])]))"
    )
    return json.loads(compose("exec", "-T", "dashboard", "python3", "-c", script, sql).stdout)


def audit_events() -> list[dict]:
    """Read the dashboard audit log (the lab's stand-in for a SIEM collector)."""
    rows = db_rows("SELECT * FROM audit_log ORDER BY id")
    for row in rows:
        row["detail"] = json.loads(row["detail"])
    return rows


def metadata_events() -> list[dict]:
    """Read the JSON sensor events written by the metadata service."""
    out = compose("logs", "--no-color", "--no-log-prefix", "metadata").stdout
    events = []
    for line in out.splitlines():
        if line.startswith("{"):
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return events
