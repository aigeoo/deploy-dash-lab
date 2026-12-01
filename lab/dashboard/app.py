"""Deploy-dash: internal deployment dashboard (lab service).

Developers propose deploys, a lead approves them, and the build runner executes
them using a build plugin fetched from the internal artifact mirror.

Every seeded weakness keeps its vulnerable code path and gains a remediation
behind ``fixed("<OWASP id>")`` (see lab/common/labconfig.py). Finding ids and
their mapping to OWASP categories are listed in docs/findings.md.
"""

from __future__ import annotations

import functools
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections import deque
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, Response, g, jsonify, request

from labconfig import ACTIVE_FIXES, fixed, secret

DB_PATH = Path(os.environ.get("DASHBOARD_DB", "/var/lib/dashboard/app.db"))
LOG_DIR = Path(os.environ.get("LOG_DIR", "/var/log/app"))
MIRROR_URL = os.environ.get("MIRROR_URL", "http://mirror:8081")
SEED_PLUGIN = Path(os.environ.get("SEED_PLUGIN", "/srv/seed/deploy-runner-utils.tar.gz"))

# F-01: the shared runner token is committed in lab/runner/seeds.env.
STATIC_RUNNER_TOKEN = os.environ.get("RUNNER_SERVICE_TOKEN", "")
RUNNER_NODE_KEY = secret("RUNNER_NODE_KEY", required_by="A07")
RUNNER_TOKEN_TTL = 300

# F-02: the vulnerable vault key is baked into the image.
STATIC_VAULT_KEY = b"deploydash-static-key!!"
VAULT_KEY = secret("VAULT_KEY", required_by="A02")
VAULT_PLAINTEXT = b"AKIA-FAKE-123"

MIRROR_TOKEN = secret("MIRROR_TOKEN", required_by="A08")

PROD_PLUGIN = "platform/deploy-runner-utils"
PROD_PLUGIN_ALIAS = "deploy-runner-utils"
PLUGIN_NAME_RE = re.compile(r"(?:[a-z0-9-]+/)?[a-z0-9][a-z0-9._-]*")
LOG_NAME_RE = re.compile(r"[A-Za-z0-9._-]+")
REDACT_RE = re.compile(r"TOKEN|KEY|SECRET", re.IGNORECASE)
STALE_APPROVAL_WINDOW = 172_800

log = logging.getLogger("deploydash")
app = Flask(__name__)


# --------------------------------------------------------------------------
# Persistence
# --------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    api_key  TEXT UNIQUE NOT NULL,
    role     TEXT NOT NULL CHECK (role IN ('dev', 'lead')),
    team     TEXT NOT NULL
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
    name          TEXT PRIMARY KEY,
    owner_team    TEXT NOT NULL,
    sha256        TEXT NOT NULL,
    mirror_path   TEXT NOT NULL,
    registered_by TEXT NOT NULL,
    registered_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS plugin_aliases (
    alias       TEXT PRIMARY KEY,
    plugin_name TEXT NOT NULL REFERENCES plugins (name)
);
CREATE TABLE IF NOT EXISTS runner_tokens (
    token_sha256 TEXT PRIMARY KEY,
    expires_at   INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY,
    event_type TEXT NOT NULL,
    actor      TEXT NOT NULL,
    detail     TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
"""

SEED_USERS = (
    ("alice", "dev-alice-key-7734", "dev", "team-alpha"),
    ("bob", "lead-bob-key-9121", "lead", "platform"),
)


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = connect()
    return g.db


@app.teardown_appcontext
def close_db(_exc: BaseException | None) -> None:
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    now = int(time.time())
    seed_sha = hashlib.sha256(SEED_PLUGIN.read_bytes()).hexdigest()
    conn = connect()
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(SCHEMA)
        conn.executemany(
            "INSERT OR IGNORE INTO users (username, api_key, role, team) VALUES (?, ?, ?, ?)",
            SEED_USERS,
        )
        # A prod deploy approved yesterday: the "warm" approval F-08 abuses.
        conn.execute(
            "INSERT OR IGNORE INTO deploys (id, artifact, environment, status,"
            " proposed_by, approved_by, approved_at, created_at)"
            " VALUES (1, 'payments-service:1.4.2', 'prod', 'executed', 'alice', 'bob', ?, ?)",
            (now - 86_400, now - 90_000),
        )
        conn.execute(
            "INSERT OR IGNORE INTO plugins (name, owner_team, sha256, mirror_path,"
            " registered_by, registered_at) VALUES (?, 'platform', ?, ?, 'bob', ?)",
            (PROD_PLUGIN, seed_sha, f"{PROD_PLUGIN_ALIAS}.tar.gz", now),
        )
        conn.execute(
            "INSERT OR IGNORE INTO plugin_aliases (alias, plugin_name) VALUES (?, ?)",
            (PROD_PLUGIN_ALIAS, PROD_PLUGIN),
        )
        conn.commit()
    finally:
        conn.close()


# --------------------------------------------------------------------------
# Audit and logging
# --------------------------------------------------------------------------


def configure_logging() -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        handlers=[logging.FileHandler(LOG_DIR / "app.log"), logging.StreamHandler()],
    )


def audit(event_type: str, actor: str, **detail: object) -> None:
    """Append a structured event to the audit log."""
    payload = json.dumps(detail, sort_keys=True)
    db().execute(
        "INSERT INTO audit_log (event_type, actor, detail, created_at) VALUES (?, ?, ?, ?)",
        (event_type, actor, payload, int(time.time())),
    )
    db().commit()
    log.info("audit %s actor=%s %s", event_type, actor, payload)


def catalogue_audit(event_type: str, actor: str, **detail: object) -> None:
    """Events that only exist once the F-10 (A09) audit catalogue is active."""
    if fixed("A09"):
        audit(event_type, actor, **detail)


def error(message: str, status: int) -> tuple[Response, int]:
    return jsonify(error=message), status


# --------------------------------------------------------------------------
# Authentication
# --------------------------------------------------------------------------


def require_user(role: str | None = None):
    """Decorator: resolve the caller from X-API-Key and optionally check role."""

    def decorator(view):
        @functools.wraps(view)
        def wrapper(*args, **kwargs):
            key = request.headers.get("X-API-Key", "")
            user = db().execute("SELECT * FROM users WHERE api_key = ?", (key,)).fetchone()
            if user is None:
                return error("unauthenticated", 401)
            if role is not None and user["role"] != role:
                return error("forbidden", 403)
            g.user = user
            return view(*args, **kwargs)

        return wrapper

    return decorator


def runner_token_valid(presented: str) -> bool:
    if not presented:
        return False
    if fixed("A07"):
        digest = hashlib.sha256(presented.encode()).hexdigest()
        row = db().execute(
            "SELECT 1 FROM runner_tokens WHERE token_sha256 = ? AND expires_at > ?",
            (digest, int(time.time())),
        ).fetchone()
        return row is not None
    return hmac.compare_digest(presented, STATIC_RUNNER_TOKEN)


def require_runner(view):
    """Decorator: the caller must present a valid runner token."""

    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        if not runner_token_valid(request.headers.get("X-Runner-Token", "")):
            catalogue_audit("auth.runner_denied", "unknown", path=request.path)
            return error("forbidden", 403)
        return view(*args, **kwargs)

    return wrapper


@app.post("/api/auth/token")
def issue_runner_token():
    """F-01 fix: exchange the runner's node key for a short-lived token."""
    if not fixed("A07"):
        return error("not found", 404)
    body = request.get_json(silent=True) or {}
    if not hmac.compare_digest(str(body.get("node_key", "")), RUNNER_NODE_KEY):
        catalogue_audit("auth.runner_denied", "unknown", path=request.path)
        return error("forbidden", 403)
    token = secrets.token_urlsafe(32)
    db().execute(
        "INSERT INTO runner_tokens (token_sha256, expires_at) VALUES (?, ?)",
        (hashlib.sha256(token.encode()).hexdigest(), int(time.time()) + RUNNER_TOKEN_TTL),
    )
    db().commit()
    catalogue_audit("runner.token_issued", "svc-ci", ttl=RUNNER_TOKEN_TTL)
    return jsonify(token=token, expires_in=RUNNER_TOKEN_TTL)


# --------------------------------------------------------------------------
# Health
# --------------------------------------------------------------------------


@app.get("/healthz")
def healthz() -> Response:
    return jsonify(status="ok", fixes=sorted(ACTIVE_FIXES))


# --------------------------------------------------------------------------
# Plugin registry
# --------------------------------------------------------------------------


def fetch_from_mirror(mirror_path: str) -> bytes:
    req = urllib.request.Request(
        f"{MIRROR_URL}/fetch?path={mirror_path}",
        headers={"X-Mirror-Token": MIRROR_TOKEN} if MIRROR_TOKEN else {},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.read()


def deny_registration(name: str, reason: str, status: int) -> tuple[Response, int]:
    catalogue_audit(
        "plugin.register_denied", g.user["username"],
        name=name, team=g.user["team"], reason=reason,
    )
    return error(reason, status)


@app.post("/api/plugins")
@require_user()
def register_plugin():
    """Register a plugin tarball that is already stored on the mirror.

    Vulnerable: any user may register any name, including the bare name the
    prod pipeline resolves (F-03), and nothing is audited (F-10).
    """
    user = g.user
    name = str((request.get_json(silent=True) or {}).get("name", ""))
    if not PLUGIN_NAME_RE.fullmatch(name):
        return error("invalid plugin name", 400)

    if fixed("A01"):
        if "/" not in name:
            return deny_registration(name, "plugin names must be namespaced as team/name", 400)
        if name.split("/", 1)[0] != user["team"]:
            return deny_registration(name, f"cannot register outside namespace {user['team']}", 403)

    mirror_path = f"{name}.tar.gz"
    try:
        blob = fetch_from_mirror(mirror_path)
    except urllib.error.HTTPError as exc:
        return error(f"mirror fetch failed: HTTP {exc.code}", 502)
    except urllib.error.URLError as exc:
        return error(f"mirror unreachable: {exc.reason}", 502)

    # The digest is computed here from the mirror's bytes, never taken from
    # the caller; the runner re-verifies it before execution (F-04 fix).
    sha = hashlib.sha256(blob).hexdigest()
    previous = db().execute("SELECT * FROM plugins WHERE name = ?", (name,)).fetchone()
    db().execute(
        "INSERT OR REPLACE INTO plugins (name, owner_team, sha256, mirror_path,"
        " registered_by, registered_at) VALUES (?, ?, ?, ?, ?, ?)",
        (name, user["team"], sha, mirror_path, user["username"], int(time.time())),
    )
    db().commit()

    catalogue_audit("plugin.registered", user["username"], name=name, team=user["team"], sha256=sha)
    if previous is not None and previous["sha256"] != sha:
        catalogue_audit(
            "plugin.digest_changed", user["username"],
            name=name, team=user["team"], previous_owner=previous["owner_team"],
            old_sha256=previous["sha256"], new_sha256=sha,
        )
    return jsonify(registered=name, sha256=sha), 201


@app.get("/api/plugins")
@require_user()
def list_plugins():
    rows = db().execute("SELECT name, owner_team, sha256 FROM plugins ORDER BY name").fetchall()
    return jsonify(plugins=[dict(r) for r in rows])


def resolve_plugin(name: str) -> sqlite3.Row | None:
    """Resolve the plugin a pipeline reference points at.

    Vulnerable: an exact-name registration wins over the curated alias, so a
    bare name registered by anyone shadows the prod plugin (F-03).
    Fixed: curated aliases always win.
    """
    alias = db().execute(
        "SELECT plugin_name FROM plugin_aliases WHERE alias = ?", (name,)
    ).fetchone()
    exact = db().execute("SELECT * FROM plugins WHERE name = ?", (name,)).fetchone()
    if exact is not None and not (fixed("A01") and alias is not None):
        return exact
    if alias is None:
        return None
    return db().execute(
        "SELECT * FROM plugins WHERE name = ?", (alias["plugin_name"],)
    ).fetchone()


@app.get("/api/runner/resolve/<path:name>")
@require_runner
def runner_resolve(name: str):
    row = resolve_plugin(name)
    if row is None:
        return error("no plugin", 404)
    fields = ("name", "owner_team", "sha256", "mirror_path")
    return jsonify(plugin={key: row[key] for key in fields})


# --------------------------------------------------------------------------
# Deploys
# --------------------------------------------------------------------------


@app.post("/api/deploys")
@require_user()
def propose_deploy():
    body = request.get_json(silent=True) or {}
    artifact = body.get("artifact")
    environment = body.get("environment", "staging")
    if not artifact or environment not in ("staging", "prod"):
        return error("artifact and environment (staging|prod) required", 400)
    cur = db().execute(
        "INSERT INTO deploys (artifact, environment, status, proposed_by, created_at)"
        " VALUES (?, ?, 'proposed', ?, ?)",
        (artifact, environment, g.user["username"], int(time.time())),
    )
    db().commit()
    audit("deploy.proposed", g.user["username"], deploy_id=cur.lastrowid, artifact=artifact)
    return jsonify(deploy_id=cur.lastrowid, status="proposed"), 201


@app.get("/api/deploys")
@require_user()
def list_deploys():
    rows = db().execute(
        "SELECT id, artifact, environment, status, proposed_by, approved_by"
        " FROM deploys ORDER BY id DESC LIMIT 100"
    ).fetchall()
    return jsonify(deploys=[dict(r) for r in rows])


@app.get("/api/deploys/<int:deploy_id>")
@require_user()
def get_deploy(deploy_id: int):
    row = db().execute("SELECT * FROM deploys WHERE id = ?", (deploy_id,)).fetchone()
    return jsonify(deploy=dict(row)) if row else error("not found", 404)


@app.post("/api/deploys/<int:deploy_id>/approve")
@require_user(role="lead")
def approve_deploy(deploy_id: int):
    row = db().execute("SELECT status FROM deploys WHERE id = ?", (deploy_id,)).fetchone()
    if row is None:
        return error("not found", 404)
    if row["status"] != "proposed":
        return error(f"deploy is {row['status']}, not proposed", 409)
    db().execute(
        "UPDATE deploys SET status = 'approved', approved_by = ?, approved_at = ? WHERE id = ?",
        (g.user["username"], int(time.time()), deploy_id),
    )
    db().commit()
    audit("deploy.approved", g.user["username"], deploy_id=deploy_id)
    return jsonify(status="approved")


def inherited_approval(artifact: str) -> sqlite3.Row | None:
    """F-08: any recent approval of the same artifact name is accepted."""
    return db().execute(
        "SELECT id FROM deploys WHERE status IN ('approved', 'executed')"
        " AND artifact = ? AND approved_at > ? LIMIT 1",
        (artifact, int(time.time()) - STALE_APPROVAL_WINDOW),
    ).fetchone()


@app.post("/api/runner/execute")
@require_runner
def runner_execute():
    deploy_id = (request.get_json(silent=True) or {}).get("deploy_id")
    row = db().execute("SELECT * FROM deploys WHERE id = ?", (deploy_id,)).fetchone()
    if row is None:
        return error("not found", 404)

    approval_source = "direct"
    if row["status"] != "approved":
        if fixed("A04"):
            catalogue_audit(
                "deploy.execute_denied", "svc-ci",
                deploy_id=deploy_id, artifact=row["artifact"], status=row["status"],
            )
            return error("deploy not approved", 409)
        inherited = inherited_approval(row["artifact"])
        if inherited is None:
            return error("deploy not approved", 409)
        approval_source = f"inherited:{inherited['id']}"
        log.warning("deploy %s executed under approval of deploy %s", deploy_id, inherited["id"])

    db().execute("UPDATE deploys SET status = 'executed' WHERE id = ?", (deploy_id,))
    db().commit()
    detail: dict[str, object] = {"deploy_id": deploy_id, "artifact": row["artifact"]}
    if fixed("A09"):
        detail.update(approved_by=row["approved_by"], approval_source=approval_source)
    audit("deploy.executed", "svc-ci", **detail)
    return jsonify(status="executed")


# --------------------------------------------------------------------------
# Build logs
# --------------------------------------------------------------------------


def tail_log(name: str, lines: int = 50) -> str | None:
    """F-07 fix: allowlisted file name, read in-process (no shell)."""
    if not LOG_NAME_RE.fullmatch(name):
        return None
    path = LOG_DIR / name
    if not path.is_file():
        return ""
    with path.open(errors="replace") as handle:
        return "".join(deque(handle, maxlen=lines))


@app.get("/api/runner/logs")
@require_runner
def runner_logs():
    name = request.args.get("path", "app.log")
    if fixed("A03"):
        content = tail_log(name)
        if content is None:
            return error("invalid log path", 400)
        return jsonify(log=content)
    # F-07: the parameter is interpolated into a shell command.
    proc = subprocess.run(
        f"tail -n 50 {LOG_DIR}/{name}", shell=True, capture_output=True, text=True
    )
    return jsonify(log=proc.stdout[-20_000:])


# --------------------------------------------------------------------------
# Vault
# --------------------------------------------------------------------------


def seal(plaintext: bytes) -> dict[str, str]:
    if fixed("A02"):
        nonce = secrets.token_bytes(12)
        ciphertext = AESGCM(bytes.fromhex(VAULT_KEY)).encrypt(nonce, plaintext, b"vault")
        return {"blob": (nonce + ciphertext).hex(), "cipher": "aes-256-gcm"}
    # F-02: ECB-style block transform under a key shipped in the image.
    padded = plaintext + bytes(-len(plaintext) % 8)
    blob = bytes(b ^ STATIC_VAULT_KEY[i % 8] for i, b in enumerate(padded))
    return {"blob": blob.hex(), "cipher": "ecb-demo"}


@app.get("/api/vault")
@require_user(role="lead")
def vault_read():
    return jsonify(seal(VAULT_PLAINTEXT))


# --------------------------------------------------------------------------
# Debug
# --------------------------------------------------------------------------


@app.get("/admin/env")
def admin_env():
    """F-06: debug introspection; unauthenticated unless A05 is fixed."""
    if fixed("A05"):
        key = request.headers.get("X-API-Key", "")
        user = db().execute("SELECT role FROM users WHERE api_key = ?", (key,)).fetchone()
        if user is None or user["role"] != "lead":
            return error("forbidden", 403)
    env = {k: v for k, v in os.environ.items() if not REDACT_RE.search(k)}
    return jsonify(env=env, mirror=MIRROR_URL, python=sys.version)


@app.errorhandler(404)
@app.errorhandler(405)
def http_error(exc):
    return error(exc.name.lower(), exc.code)


configure_logging()
init_db()
