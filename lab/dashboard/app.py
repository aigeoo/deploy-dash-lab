"""Deploy-dash: internal deployment dashboard.

Contains ten seeded weaknesses (one per OWASP Top 10 2021 category) and their
remediations. Remediations activate when HARDENED=1; individual fixes can be
disabled for defence-in-depth analysis by listing their ids in HARDENED_SKIP
(e.g. HARDENED_SKIP=A03,A04). Finding-to-code mapping: docs/findings.md.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

from flask import Flask, Response, g, jsonify, request

DB_PATH = Path(os.environ.get("DASHBOARD_DB", "/var/lib/dashboard/app.db"))
MIRROR_URL = os.environ.get("MIRROR_URL", "http://mirror:8081")
SEED_PLUGIN_DIR = Path(os.environ.get("SEED_PLUGIN_DIR", "/srv/seed-plugin"))
LOG_DIR = Path(os.environ.get("LOG_DIR", "/var/log/app"))

HARDENED = os.environ.get("HARDENED") == "1"
HARDENED_SKIP = {s for s in os.environ.get("HARDENED_SKIP", "").split(",") if s}
MIRROR_TOKEN = os.environ.get("MIRROR_TOKEN", "")
VAULT_KEY = os.environ.get("VAULT_KEY", "")
RUNNER_NODE_KEY = os.environ.get("RUNNER_NODE_KEY", "")
TOKEN_TTL = 300

RUNNER_SERVICE_TOKEN = "svc-ci-static-token-0001"
PROD_PLUGIN_ALIAS = "deploy-runner-utils"
PROD_PLUGIN = "platform/deploy-runner-utils"

log = logging.getLogger("deploydash")
app = Flask(__name__)


def hardened(fix_id: str) -> bool:
    return HARDENED and fix_id not in HARDENED_SKIP


def db() -> sqlite3.Connection:
    conn = getattr(g, "_db", None)
    if conn is None:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        g._db = conn
    return conn


@app.teardown_appcontext
def _close_db(_exc: object) -> None:
    conn = getattr(g, "_db", None)
    if conn is not None:
        conn.close()


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id       INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    api_key  TEXT NOT NULL,
    role     TEXT NOT NULL CHECK (role IN ('dev', 'lead', 'svc')),
    team     TEXT NOT NULL DEFAULT 'platform'
);
CREATE TABLE IF NOT EXISTS deploys (
    id          INTEGER PRIMARY KEY,
    artifact    TEXT NOT NULL,
    environment TEXT NOT NULL CHECK (environment IN ('staging', 'prod')),
    status      TEXT NOT NULL CHECK (status IN ('proposed', 'approved', 'executed')),
    proposed_by TEXT NOT NULL,
    approved_by TEXT,
    approved_at INTEGER,
    created_at  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS plugins (
    id          INTEGER PRIMARY KEY,
    name        TEXT UNIQUE NOT NULL,
    owner_team  TEXT NOT NULL,
    sha256      TEXT NOT NULL,
    uploaded_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS plugin_aliases (
    alias       TEXT PRIMARY KEY,
    plugin_name TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS issued_tokens (
    token      TEXT PRIMARY KEY,
    username   TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY,
    event_type TEXT NOT NULL,
    actor      TEXT NOT NULL,
    detail     TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
"""


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(SCHEMA)
    conn.execute(
        "INSERT OR IGNORE INTO users (id, username, api_key, role, team)"
        " VALUES (1, 'alice', 'dev-alice-key-7734', 'dev', 'team-alpha')"
    )
    conn.execute(
        "INSERT OR IGNORE INTO users (id, username, api_key, role, team)"
        " VALUES (2, 'bob', 'lead-bob-key-9121', 'lead', 'platform')"
    )
    conn.execute(
        "INSERT OR IGNORE INTO users (id, username, api_key, role, team)"
        " VALUES (3, 'svc-ci', ?, 'svc', 'platform')",
        (RUNNER_SERVICE_TOKEN,),
    )
    conn.execute(
        "INSERT OR IGNORE INTO deploys (id, artifact, environment, status,"
        " proposed_by, approved_by, approved_at, created_at)"
        " VALUES (1, 'payments-service:1.4.2', 'prod', 'executed',"
        " 'alice', 'bob', ?, ?)",
        (int(time.time()) - 86_400, int(time.time()) - 90_000),
    )
    conn.commit()
    conn.close()

    plugin_store = Path(os.environ.get("PLUGIN_STORE", "/srv/plugins"))
    plugin_store.mkdir(parents=True, exist_ok=True)
    target = plugin_store / "deploy-runner-utils.tar.gz"
    if not target.exists() and SEED_PLUGIN_DIR.exists():
        shutil.copy(SEED_PLUGIN_DIR / "deploy-runner-utils.tar.gz", target)
    if target.exists():
        sha = hashlib.sha256(target.read_bytes()).hexdigest()
        conn = sqlite3.connect(DB_PATH)
        if hardened("A01"):
            conn.execute(
                "INSERT OR IGNORE INTO plugins (name, owner_team, sha256, uploaded_at)"
                " VALUES (?, 'platform', ?, ?)",
                (PROD_PLUGIN, sha, int(time.time())),
            )
            conn.execute(
                "INSERT OR IGNORE INTO plugin_aliases (alias, plugin_name)"
                " VALUES (?, ?)",
                (PROD_PLUGIN_ALIAS, PROD_PLUGIN),
            )
        else:
            conn.execute(
                "INSERT OR IGNORE INTO plugins (name, owner_team, sha256, uploaded_at)"
                " VALUES ('deploy-runner-utils', 'seed', ?, ?)",
                (sha, int(time.time())),
            )
        conn.commit()
        conn.close()


def configure_logging() -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=[
            logging.FileHandler(LOG_DIR / "app.log"),
            logging.StreamHandler(),
        ],
    )


def audit(event_type: str, actor: str, detail: str) -> None:
    db().execute(
        "INSERT INTO audit_log (event_type, actor, detail, created_at)"
        " VALUES (?, ?, ?, ?)",
        (event_type, actor, detail, int(time.time())),
    )
    db().commit()
    log.info("audit %s actor=%s %s", event_type, actor, detail)


def current_user() -> sqlite3.Row | None:
    key = request.headers.get("X-API-Key", "")
    if not key:
        return None
    return db().execute(
        "SELECT * FROM users WHERE api_key = ?", (key,)
    ).fetchone()


def require_user():
    user = current_user()
    if user is None:
        return None, (jsonify(error="unauthenticated"), 401)
    return user, None


def require_role(role: str):
    user, err = require_user()
    if err:
        return None, err
    if user["role"] != role:
        return None, (jsonify(error="forbidden"), 403)
    return user, None


def token_matches(presented: str) -> bool:
    if hardened("A07"):
        row = db().execute(
            "SELECT * FROM issued_tokens WHERE token=? AND expires_at > ?",
            (presented, int(time.time())),
        ).fetchone()
        return row is not None
    return presented == RUNNER_SERVICE_TOKEN


def issue_runner_token() -> dict:
    token = secrets.token_hex(16)
    expires = int(time.time()) + TOKEN_TTL
    db().execute(
        "INSERT INTO issued_tokens (token, username, expires_at) VALUES (?, ?, ?)",
        (token, "svc-ci", expires),
    )
    db().commit()
    return {"token": token, "expires_in": TOKEN_TTL}


@app.get("/healthz")
def healthz() -> Response:
    return jsonify(status="ok")


@app.post("/api/auth/token")
def auth_token():
    if not hardened("A07"):
        return jsonify(error="not found"), 404
    body = request.get_json(silent=True) or {}
    if body.get("node_key") != RUNNER_NODE_KEY:
        return jsonify(error="forbidden"), 403
    return jsonify(issue_runner_token())


@app.post("/api/plugins")
def register_plugin():
    user, err = require_user()
    if err:
        return err
    body = request.get_json(silent=True) or {}
    name = body.get("name")
    if not name or "/" in name and name.count("/") != 1:
        return jsonify(error="invalid plugin name"), 400

    if hardened("A01"):
        if "/" not in name:
            return jsonify(error="plugin names must be namespaced as team/name"), 400
        namespace = name.split("/", 1)[0]
        if namespace != user["team"]:
            return jsonify(error=f"cannot register outside team namespace {user['team']}"), 403

    mirror_path = f"{name}.tar.gz"
    expected_digest = body.get("sha256")

    headers = {}
    if hardened("A08"):
        headers["X-Mirror-Token"] = MIRROR_TOKEN
    url = f"{MIRROR_URL}/fetch?path={mirror_path}"
    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=10) as resp:
            blob = resp.read()
    except urllib.error.HTTPError as exc:
        return jsonify(error=f"mirror fetch failed: {exc.code}"), 502
    except urllib.error.URLError as exc:
        return jsonify(error=f"mirror fetch failed: {exc}"), 502

    sha = hashlib.sha256(blob).hexdigest()
    if hardened("A08"):
        if not expected_digest:
            return jsonify(error="sha256 digest required at registration"), 400
        if not hmac.compare_digest(sha, expected_digest):
            return jsonify(error="tarball digest does not match registered digest"), 409

    old = db().execute(
        "SELECT sha256 FROM plugins WHERE name=?", (name,)
    ).fetchone()
    db().execute(
        "INSERT OR REPLACE INTO plugins (name, owner_team, sha256, uploaded_at)"
        " VALUES (?, ?, ?, ?)",
        (name, user["team"], sha, int(time.time())),
    )
    db().commit()
    if hardened("A09"):
        audit("plugin.registered", user["username"], f"{name} sha={sha}")
        if old is not None and old["sha256"] != sha:
            audit(
                "plugin.digest_changed",
                user["username"],
                f"{name} old={old['sha256'][:12]} new={sha[:12]}",
            )
    return jsonify(registered=name, sha256=sha), 201


@app.get("/api/plugins")
def list_plugins():
    rows = db().execute("SELECT name, owner_team, sha256 FROM plugins").fetchall()
    return jsonify(plugins=[dict(r) for r in rows])


def resolve_plugin_record(name: str) -> sqlite3.Row | None:
    if hardened("A01") and name == PROD_PLUGIN_ALIAS:
        name = PROD_PLUGIN
    return db().execute(
        "SELECT name, owner_team, sha256 FROM plugins WHERE name=?", (name,)
    ).fetchone()


@app.post("/api/deploys")
def propose_deploy():
    user, err = require_user()
    if err:
        return err
    body = request.get_json(silent=True) or {}
    artifact = body.get("artifact")
    environment = body.get("environment", "staging")
    if not artifact:
        return jsonify(error="artifact required"), 400
    cur = db().execute(
        "INSERT INTO deploys (artifact, environment, status, proposed_by,"
        " created_at) VALUES (?, ?, 'proposed', ?, ?)",
        (artifact, environment, user["username"], int(time.time())),
    )
    db().commit()
    audit("deploy.proposed", user["username"], f"deploy {cur.lastrowid} {artifact}")
    return jsonify(deploy_id=cur.lastrowid, status="proposed"), 201


@app.post("/api/deploys/<int:deploy_id>/approve")
def approve_deploy(deploy_id: int):
    user, err = require_role("lead")
    if err:
        return err
    row = db().execute(
        "SELECT * FROM deploys WHERE id = ?", (deploy_id,)
    ).fetchone()
    if row is None:
        return jsonify(error="not found"), 404
    db().execute(
        "UPDATE deploys SET status='approved', approved_by=?, approved_at=?"
        " WHERE id=?",
        (user["username"], int(time.time()), deploy_id),
    )
    db().commit()
    audit("deploy.approved", user["username"], f"deploy {deploy_id}")
    return jsonify(status="approved")


@app.post("/api/runner/execute")
def runner_execute():
    token = request.headers.get("X-Runner-Token", "")
    if not token_matches(token):
        return jsonify(error="forbidden"), 403
    body = request.get_json(silent=True) or {}
    deploy_id = body.get("deploy_id")
    row = db().execute(
        "SELECT * FROM deploys WHERE id = ?", (deploy_id,)
    ).fetchone()
    if row is None:
        return jsonify(error="not found"), 404
    if row["status"] != "approved":
        if hardened("A04"):
            audit(
                "deploy.execute_denied",
                "svc-ci",
                f"deploy {deploy_id} reason=not_approved artifact={row['artifact']}",
            )
            return jsonify(error="deploy not approved"), 409
        recent = db().execute(
            "SELECT * FROM deploys WHERE status IN ('approved', 'executed')"
            " AND artifact=? AND approved_at > ? LIMIT 1",
            (row["artifact"], int(time.time()) - 172_800),
        ).fetchone()
        if recent is None:
            return jsonify(error="deploy not approved"), 409
        log.warning(
            "deploy %d executed under stale approval from deploy %d",
            deploy_id,
            recent["id"],
        )
    db().execute(
        "UPDATE deploys SET status='executed' WHERE id=?", (deploy_id,)
    )
    db().commit()
    audit("deploy.executed", "svc-ci", f"deploy {deploy_id}")
    return jsonify(status="executed")


@app.get("/api/deploys")
def list_deploys():
    user, err = require_user()
    if err:
        return err
    rows = db().execute(
        "SELECT id, artifact, environment, status, proposed_by, approved_by"
        " FROM deploys ORDER BY id DESC LIMIT 100"
    ).fetchall()
    return jsonify(deploys=[dict(r) for r in rows])


@app.get("/api/runner/logs")
def runner_logs():
    token = request.headers.get("X-Runner-Token", "")
    if not token_matches(token):
        return jsonify(error="forbidden"), 403
    log_name = request.args.get("path", "build.log")
    if hardened("A03"):
        if not re.fullmatch(r"[A-Za-z0-9._-]+", log_name):
            return jsonify(error="invalid log path"), 400
        proc = subprocess.run(
            ["tail", "-n", "50", f"/var/log/app/{log_name}"],
            capture_output=True,
            text=True,
        )
    else:
        cmd = f"tail -n 50 /var/log/app/{log_name}"
        proc = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return jsonify(log=proc.stdout[-20_000:])


def vault_encrypt(plaintext: bytes) -> dict:
    if hardened("A02"):
        key = VAULT_KEY.encode()
        nonce = secrets.token_bytes(8)
        blocks = [
            bytes(a ^ b for a, b in zip(block, hmac.new(key, nonce + bytes([i]), hashlib.sha256).digest()))
            for i, block in enumerate(
                plaintext[j : j + 8].ljust(8, b"\0") for j in range(0, len(plaintext), 8)
            )
        ]
        ct = b"".join(blocks)
        tag = hmac.new(key, b"tag" + nonce + ct, hashlib.sha256).hexdigest()
        return {"blob": (nonce + ct).hex(), "tag": tag, "cipher": "hmac-stream-aead"}
    padded = plaintext + bytes(8 - len(plaintext) % 8)
    enc = bytes(
        b ^ ECB_KEY[i % 8] for i, b in enumerate(padded)
    )
    return {"blob": enc.hex(), "cipher": "aes-128-ecb"}


ECB_KEY = b"deploydash-static-key!!"


@app.get("/api/vault")
def vault_read():
    user, err = require_user()
    if err:
        return err
    return jsonify(vault_encrypt(b"AKIA-FAKE-123"))


@app.post("/api/runner/prepare")
def runner_prepare():
    token = request.headers.get("X-Runner-Token", "")
    if not token_matches(token):
        return jsonify(error="forbidden"), 403
    body = request.get_json(silent=True) or {}
    artifact = body.get("artifact")
    row = resolve_plugin_record(artifact)
    if row is None:
        return jsonify(error="no plugin"), 404
    mirror_path = f"{row['name']}.tar.gz"
    return jsonify(
        plugin=row["name"],
        mirror_path=mirror_path,
        sha256=row["sha256"],
    )


@app.get("/api/runner/resolve/<path:name>")
def runner_resolve(name: str):
    token = request.headers.get("X-Runner-Token", "")
    if not token_matches(token):
        return jsonify(error="forbidden"), 403
    row = resolve_plugin_record(name)
    if row is None:
        return jsonify(error="no plugin"), 404
    return jsonify(plugin=dict(row))


@app.get("/admin/env")
def admin_env():
    if hardened("A05"):
        _user, err = require_role("lead")
        if err:
            return err
    return jsonify(
        python=os.sys.version,
        env={k: v for k, v in os.environ.items() if "TOKEN" not in k and "KEY" not in k},
        mirror=MIRROR_URL,
    )


configure_logging()
init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
