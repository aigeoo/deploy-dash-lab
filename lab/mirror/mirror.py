"""Internal artifact mirror.

Serves plugin tarballs to the dashboard and build runner. Deliberately plain
HTTP with no integrity metadata (VULN A08): the URL is published in the
dashboard config and any container on the internal segment can push new
tarballs, so a dev-registered plugin instantly shadows the prod plugin.
"""

from __future__ import annotations

import os
from pathlib import Path

from flask import Flask, abort, request

app = Flask(__name__)
PLUGIN_STORE = Path(os.environ.get("PLUGIN_STORE", "/srv/plugins"))


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.get("/fetch")
def fetch():
    rel = request.args.get("path", "")
    target = (PLUGIN_STORE / rel.lstrip("/")).resolve()
    # Path confinement only; no integrity or authz on purpose (VULN A08).
    if not str(target).startswith(str(PLUGIN_STORE.resolve())):
        abort(400)
    if not target.is_file():
        abort(404)
    return target.read_bytes(), 200, {"Content-Type": "application/gzip"}


@app.put("/upload/<path:name>")
def upload(name: str):
    """Accept a tarball push. Unauthenticated by design (VULN A08)."""
    target = PLUGIN_STORE / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(request.get_data())
    return {"stored": name, "bytes": target.stat().st_size}, 201


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8081)
