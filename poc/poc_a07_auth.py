"""PoC A07 (F-01): Authentication failure - static, committed runner token.

The runner authenticates with one shared token committed in
`lab/runner/seeds.env`. Anyone who reads the repository can present it as a
valid runner identity. The hardened build rejects it: runner tokens are
short-lived and issued only in exchange for a node key.
"""

from __future__ import annotations

from pathlib import Path

import _poc


def committed_token() -> str:
    """Read the token straight from the repository, as an attacker would."""
    for line in Path("lab/runner/seeds.env").read_text().splitlines():
        if line.startswith("RUNNER_SERVICE_TOKEN="):
            return line.split("=", 1)[1].strip().strip('"')
    return _poc.STATIC_RUNNER_TOKEN


def main() -> None:
    token = committed_token()
    _poc.banner("A07: present the repository-seeded token as a runner")
    print(f"token from lab/runner/seeds.env: {token}")

    log_status, log_body = _poc.call(
        "GET", f"{_poc.DASHBOARD}/api/runner/logs?path=app.log",
        headers={"X-Runner-Token": token},
    )
    resolve_status, _ = _poc.call(
        "GET", f"{_poc.DASHBOARD}/api/runner/resolve/{_poc.PROD_PLUGIN_NAME}",
        headers={"X-Runner-Token": token},
    )
    print(f"/api/runner/logs -> HTTP {log_status}")
    print(f"/api/runner/resolve -> HTTP {resolve_status}")

    if resolve_status == 200 and isinstance(log_body, dict) and "log" in log_body:
        _poc.succeed("static repo-seeded token accepted as a runner identity")
    _poc.blocked("static token rejected; a short-lived issued token is required")


if __name__ == "__main__":
    main()
