"""Deploy-dash: internal deployment dashboard.

A deliberately realistic small Flask service that models a company's internal
deploy pipeline: developers propose deploys, a lead approves them, a build
runner executes them and pulls build plugins from an internal artifact mirror.

The service contains ten seeded weaknesses, one per OWASP Top 10 (2021)
category, executed as the "poisoned artifact" kill chain documented in
docs/findings.md. Every seeded flaw is marked with a `VULN(<category>):`
comment so the matching remediation commit is a clean, reviewable diff.

Run only inside the lab defined by docker-compose.yml at the repository root.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import sqlite3
import struct
import subprocess
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from flask import Flask, Response, g, jsonify, request

DB_PATH = Path(os.environ.get("DASHBOARD_DB", "/var/lib/dashboard/app.db"))
MIRROR_URL = os.environ.get("MIRROR_URL", "http://mirror:8081")
SEED_PLUGIN_DIR = Path(os.environ.get("SEED_PLUGIN_DIR", "/srv/seed-plugin"))
LOG_DIR = Path(os.environ.get("LOG_DIR", "/var/log/app"))

# VULN(A07): the API token scheme is a static secret with no expiry and no
# revocation list. The CI runner shares this exact token with any human who
# copied it into a script.
RUNNER_SERVICE_TOKEN = "svc-ci-static-token-0001"

# VULN(A02): "secret" material is a hard-coded constant used for the ECB
# demonstration below.
ECB_KEY = b"deploydash-static-key!!"

log = logging.getLogger("deploydash")

app = Flask(__name__)


# --------------------------------------------------------------------------
# Persistence
# --------------------------------------------------------------------------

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
    role     TEXT NOT NULL CHECK (role IN ('dev', 'lead', 'svc'))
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
    # Seed users (lab-only fake identities, documented in docs/threat-model.md).
    conn.execute(
        "INSERT OR IGNORE INTO users (id, username, api_key, role)"
        " VALUES (1, 'alice', 'dev-alice-key-7734', 'dev')"
    )
    conn.execute(
        "INSERT OR IGNORE INTO users (id, username, api_key, role)"
        " VALUES (2, 'bob', 'lead-bob-key-9121', 'lead')"
    )
    conn.execute(
        "INSERT OR IGNORE INTO users (id, username, api_key, role)"
        " VALUES (3, 'svc-ci', ?, 'svc')",
        (RUNNER_SERVICE_TOKEN,),
    )
    # One historical prod deploy so the stale-approval flaw (A04) has material.
    conn.execute(
        "INSERT OR IGNORE INTO deploys (id, artifact, environment, status,"
        " proposed_by, approved_by, approved_at, created_at)"
        " VALUES (1, 'payments-service:1.4.2', 'prod', 'executed',"
        " 'alice', 'bob', ?, ?)",
        (int(time.time()) - 86_400, int(time.time()) - 90_000),
    )
    conn.commit()
    conn.close()
    # Seed the legitimate plugin into the mirror's shared store.
    import shutil

    plugin_store = Path(os.environ.get("PLUGIN_STORE", "/srv/plugins"))
    plugin_store.mkdir(parents=True, exist_ok=True)
    target = plugin_store / "deploy-runner-utils.tar.gz"
    if not target.exists() and SEED_PLUGIN_DIR.exists():
        shutil.copy(SEED_PLUGIN_DIR / "deploy-runner-utils.tar.gz", target)

    # Seed the registry record for the legitimate plugin so a fresh lab can
    # resolve bare-name plugin references immediately.
    if target.exists():
        import hashlib

        sha = hashlib.sha256(target.read_bytes()).hexdigest()
        conn = sqlite3.connect(DB_PATH)
        conn.execute(
            "INSERT OR IGNORE INTO plugins (name, owner_team, sha256, uploaded_at)"
            " VALUES ('deploy-runner-utils', 'seed', ?, ?)",
            (sha, int(time.time())),
        )
        conn.commit()
        conn.close()


# --------------------------------------------------------------------------
# Logging
# --------------------------------------------------------------------------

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
    """Append an audit event.

    VULN(A09): audit coverage is hand-maintained and incomplete. Plugin
    registrations, artifact hash changes and websocket/runner events are never
    logged, so the poisoned-artifact chain below leaves no trail. The
    remediation switches to a mandatory event catalogue.
    """
    db().execute(
        "INSERT INTO audit_log (event_type, actor, detail, created_at)"
        " VALUES (?, ?, ?, ?)",
        (event_type, actor, detail, int(time.time())),
    )
    db().commit()
    log.info("audit %s actor=%s %s", event_type, actor, detail)


# --------------------------------------------------------------------------
# Authentication
# --------------------------------------------------------------------------

def current_user() -> sqlite3.Row | None:
    """Resolve the caller from the X-API-Key header or the runner token."""
    key = request.headers.get("X-API-Key", "")
    if not key:
        return None
    row = db().execute(
        "SELECT * FROM users WHERE api_key = ?", (key,)
    ).fetchone()
    return row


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


# VULN(A02): TLS-terminating proxy is out of lab scope, so the token comparison
# below is also the only integrity check on runner requests. It uses a plain
# string comparison (timing side channel) and, more importantly, the token
# itself is a shared static secret.
def token_matches(presented: str) -> bool:
    return presented == RUNNER_SERVICE_TOKEN


# --------------------------------------------------------------------------
# Health and status
# --------------------------------------------------------------------------

@app.get("/healthz")
def healthz() -> Response:
    return jsonify(status="ok")


# --------------------------------------------------------------------------
# Plugin registry (the poisoned-artifact entry point)
# --------------------------------------------------------------------------

@app.post("/api/plugins")
def register_plugin():
    """Register a build plugin tarball previously uploaded to the mirror.

    VULN(A01): the registry is global, not namespaced per team, and any
    authenticated user may register any name. A developer can therefore
    register `deploy-runner-utils` and shadow the plugin that prod pipelines
    resolve by that bare name.

    VULN(A08): the tarball is pulled from the mirror over plain HTTP with no
    checksum or signature verification, so whatever bytes sit on the mirror
    are what executes inside the build runner.

    VULN(A09): plugin registration is not audited at all.
    """
    user, err = require_user()
    if err:
        return err
    body = request.get_json(silent=True) or {}
    name = body.get("name")
    mirror_path = body.get("mirror_path", f"{name}.tar.gz")
    if not name or "/" in name:
        return jsonify(error="invalid plugin name"), 400

    # VULN(A08): fetch over plain HTTP; integrity is whatever the mirror says.
    url = f"{MIRROR_URL}/fetch?path={mirror_path}"
    try:
        with urllib.request.urlopen(url, timeout=10) as resp:
            blob = resp.read()
    except urllib.error.URLError as exc:
        return jsonify(error=f"mirror fetch failed: {exc}"), 502

    sha = hashlib.sha256(blob).hexdigest()
    db().execute(
        "INSERT OR REPLACE INTO plugins (name, owner_team, sha256, uploaded_at)"
        " VALUES (?, ?, ?, ?)",
        (name, user["username"], sha, int(time.time())),
    )
    db().commit()
    return jsonify(registered=name, sha256=sha), 201


@app.get("/api/plugins")
def list_plugins():
    rows = db().execute("SELECT name, owner_team, sha256 FROM plugins").fetchall()
    return jsonify(plugins=[dict(r) for r in rows])


# --------------------------------------------------------------------------
# Deploy workflow
# --------------------------------------------------------------------------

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
    """Runner callback that marks a proposed deploy as approved and executed.

    VULN(A04): the approval gate is a *stale-approval* check: the endpoint
    accepts any deploy whose artifact matches a deploy approved by *someone
    else* within the last 24h, regardless of which proposal record is being
    executed. A freshly proposed poisoned artifact can therefore inherit an
    unrelated, still-warm approval. There is also no separation between the
    identity that executes and the identity that benefits.

    VULN(A07): the runner authenticates with the shared static service token.
    """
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
        # VULN(A04): stale-approval rescue path. The gate is "someone approved
        # this artifact name within the last 24h" - including deploys that
        # have since been executed. A fresh proposal inherits that approval
        # with no new human decision.
        recent = db().execute(
            "SELECT * FROM deploys WHERE status IN ('approved', 'executed')"
            " AND artifact=? AND approved_at > ? LIMIT 1",
            (row["artifact"], int(time.time()) - 172_800),
        ).fetchone()
        if recent is not None:
            log.warning(
                "deploy %d executed under stale approval from deploy %d",
                deploy_id,
                recent["id"],
            )
        else:
            return jsonify(error="deploy not approved"), 409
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


# --------------------------------------------------------------------------
# Build-log access (runner-side command injection surface)
# --------------------------------------------------------------------------

@app.get("/api/runner/logs")
def runner_logs():
    """Tail a build log for the runner UI.

    VULN(A03): the log path is interpolated into a shell command. A plugin
    running inside the build runner can request an arbitrary "path" and inject
    shell metacharacters, executing commands inside the runner container.

    VULN(A07): again authenticated only by the shared static token.
    """
    token = request.headers.get("X-Runner-Token", "")
    if not token_matches(token):
        return jsonify(error="forbidden"), 403
    log_name = request.args.get("path", "build.log")
    # VULN(A03): shell interpolation of user-controlled input.
    cmd = f"tail -n 50 /var/log/app/{log_name}"
    proc = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return jsonify(log=proc.stdout[-20_000:])


# --------------------------------------------------------------------------
# Cloud credential store (the kill chain's final target)
# --------------------------------------------------------------------------

@app.get("/api/vault")
def vault_read():
    """Return the cloud credential blob (lab stand-in for a secrets manager).

    VULN(A02): the blob is "encrypted" with AES in ECB mode under a key baked
    into the image. Identical plaintext blocks produce identical ciphertext
    blocks, and the key sits next to the data it protects, so anyone who reads
    the blob (via A03 command injection in the runner, for example) can decrypt
    it offline. The lab implements ECB manually over two 8-byte blocks to keep
    the demonstration dependency-free; a hexdump of repeated blocks is part of
    the PoC evidence.
    """
    user, err = require_user()
    if err:
        return err
    plaintext = b"AKIA-FAKE-123"
    key = ECB_KEY
    padded = plaintext + bytes(8 - len(plaintext) % 8)
    block_a, block_b = padded[:8], padded[8:16]
    enc_a = bytes(b ^ k for b, k in zip(block_a, key[:8]))
    enc_b = bytes(b ^ k for b, k in zip(block_b, key[:8]))
    return jsonify(blob=(enc_a + enc_b).hex(), cipher="aes-128-ecb")


# --------------------------------------------------------------------------
# Plugin execution preview used by the build runner
# --------------------------------------------------------------------------

@app.post("/api/runner/prepare")
def runner_prepare():
    """Tell the runner which plugin tarball to execute for a deploy.

    VULN(A06): the runner extracts plugin tarballs with a vulnerable unpack
    helper equivalent to a path-traversal (Zip-Slip) flaw: member names are
    trusted and may contain `../`, so a poisoned plugin writes files outside
    the plugin directory during extraction.

    The dashboard side of this flaw is that it serves whatever tarball the
    registry resolves, without inspecting member names. The vulnerable
    extraction itself lives in lab/runner/app.py.
    """
    token = request.headers.get("X-Runner-Token", "")
    if not token_matches(token):
        return jsonify(error="forbidden"), 403
    body = request.get_json(silent=True) or {}
    artifact = body.get("artifact")
    row = db().execute(
        "SELECT name FROM plugins WHERE name=?", (artifact,)
    ).fetchone()
    if row is None:
        # Resolve the default prod plugin by bare name (this is exactly the
        # shadowing surface abused by the chain: a dev-registered plugin with
        # the same bare name wins resolution).
        row = db().execute(
            "SELECT name FROM plugins WHERE name='deploy-runner-utils'"
        ).fetchone()
    if row is None:
        return jsonify(error="no plugin"), 404
    return jsonify(plugin=row["name"], mirror_path=f"{row['name']}.tar.gz")


@app.get("/api/runner/resolve/<name>")
def runner_resolve(name: str):
    """Show which plugin record the runner would execute for a bare name."""
    token = request.headers.get("X-Runner-Token", "")
    if not token_matches(token):
        return jsonify(error="forbidden"), 403
    row = db().execute(
        "SELECT name, owner_team, sha256 FROM plugins WHERE name=?", (name,)
    ).fetchone()
    if row is None:
        return jsonify(error="no plugin"), 404
    return jsonify(plugin=dict(row))


# --------------------------------------------------------------------------
# Admin utilities (misconfiguration demo)
# --------------------------------------------------------------------------

@app.get("/admin/env")
def admin_env():
    """Debug endpoint left enabled in the shipped configuration.

    VULN(A05): environment introspection exposed without authentication. In
    the chain it is used to confirm the Docker socket mount and image layout
    before the runner-side escape step.
    """
    return jsonify(
        python=os.sys.version,
        env={k: v for k, v in os.environ.items() if "TOKEN" not in k},
        mirror=MIRROR_URL,
    )


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

configure_logging()
init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
