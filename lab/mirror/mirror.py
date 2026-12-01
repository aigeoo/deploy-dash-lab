"""Internal artifact mirror (lab service).

Stores build-plugin tarballs for the dashboard and the runner. Vulnerable: any
client on the network can fetch and overwrite tarballs (F-04). With A08 fixed,
both fetch and upload require the mirror token held only by the dashboard, the
runner and the publishing CI.
"""

from __future__ import annotations

import hmac
import logging
import os
import shutil
from pathlib import Path

from flask import Flask, abort, jsonify, request

from labconfig import fixed, secret

STORE = Path(os.environ.get("PLUGIN_STORE", "/srv/plugins")).resolve()
SEED_DIR = Path(os.environ.get("SEED_DIR", "/srv/seed"))
MIRROR_TOKEN = secret("MIRROR_TOKEN", required_by="A08")

log = logging.getLogger("mirror")
app = Flask(__name__)


def seed_store() -> None:
    """Publish the seed plugins on first start."""
    STORE.mkdir(parents=True, exist_ok=True)
    for tarball in SEED_DIR.glob("*.tar.gz"):
        target = STORE / tarball.name
        if not target.exists():
            shutil.copy(tarball, target)


def store_path(relative: str) -> Path:
    target = (STORE / relative.lstrip("/")).resolve()
    if not target.is_relative_to(STORE):
        abort(400)
    return target


@app.before_request
def authenticate() -> None:
    if request.path == "/healthz" or not fixed("A08"):
        return
    if not hmac.compare_digest(request.headers.get("X-Mirror-Token", ""), MIRROR_TOKEN):
        log.warning("rejected %s %s from %s", request.method, request.path, request.remote_addr)
        abort(403)


@app.get("/healthz")
def healthz():
    return jsonify(status="ok")


@app.get("/fetch")
def fetch():
    target = store_path(request.args.get("path", ""))
    if not target.is_file():
        abort(404)
    return target.read_bytes(), 200, {"Content-Type": "application/gzip"}


@app.put("/upload/<path:name>")
def upload(name: str):
    target = store_path(name)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(request.get_data())
    return jsonify(stored=name, bytes=target.stat().st_size), 201


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
seed_store()
