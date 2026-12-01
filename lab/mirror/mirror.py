"""Internal artifact mirror.

Serves plugin tarballs. In hardened mode requires a bearer token for both
fetch and upload; otherwise open, which is finding F-04.
"""

from __future__ import annotations

import hmac
import os
from pathlib import Path

from flask import Flask, abort, request

app = Flask(__name__)
PLUGIN_STORE = Path(os.environ.get("PLUGIN_STORE", "/srv/plugins"))
MIRROR_TOKEN = os.environ.get("MIRROR_TOKEN", "")
HARDENED = os.environ.get("HARDENED") == "1"


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.get("/fetch")
def fetch():
    if HARDENED:
        if not hmac.compare_digest(request.headers.get("X-Mirror-Token", ""), MIRROR_TOKEN):
            abort(403)
    rel = request.args.get("path", "")
    target = (PLUGIN_STORE / rel.lstrip("/")).resolve()
    if not str(target).startswith(str(PLUGIN_STORE.resolve())):
        abort(400)
    if not target.is_file():
        abort(404)
    return target.read_bytes(), 200, {"Content-Type": "application/gzip"}


@app.put("/upload/<path:name>")
def upload(name: str):
    if HARDENED:
        if not hmac.compare_digest(request.headers.get("X-Mirror-Token", ""), MIRROR_TOKEN):
            abort(403)
    target = PLUGIN_STORE / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(request.get_data())
    return {"stored": name, "bytes": target.stat().st_size}, 201


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8081)
