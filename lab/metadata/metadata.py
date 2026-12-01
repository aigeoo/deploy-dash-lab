"""Cloud-metadata stand-in (lab service).

Holds the crown-jewel cloud credential behind a bearer token, like a simplified
IMDS. In the vulnerable topology it shares a flat network with the runner
(F-09). With the A09 fix it also acts as a sensor: every credential request is
written to stdout as a JSON event that detection rule D-4 consumes.
"""

from __future__ import annotations

import json
import sys
import time

from flask import Flask, jsonify, request

from labconfig import fixed

METADATA_TOKEN = "metadata-fake-token-0001"
ROLE = "deploy-runner-role"
CREDENTIAL = {
    "AccessKeyId": "AKIA-FAKE-9876543210",
    "SecretAccessKey": "fake-secret-do-not-use",
    "Token": "fake-session-token",
    "Expiration": "2030-01-01T00:00:00Z",
}

app = Flask(__name__)


def authorized() -> bool:
    ok = request.headers.get("X-Metadata-Token") == METADATA_TOKEN
    if fixed("A09"):
        event = {
            "event": "metadata.credentials_request",
            "client": request.remote_addr,
            "path": request.path,
            "authorized": ok,
            "ts": int(time.time()),
        }
        print(json.dumps(event), file=sys.stdout, flush=True)
    return ok


@app.get("/healthz")
def healthz():
    return jsonify(status="ok")


@app.get("/latest/meta-data/iam/security-credentials/")
def list_roles():
    if not authorized():
        return jsonify(error="forbidden"), 403
    return jsonify(roles=[ROLE])


@app.get(f"/latest/meta-data/iam/security-credentials/{ROLE}")
def role_credentials():
    if not authorized():
        return jsonify(error="forbidden"), 403
    return jsonify(CREDENTIAL)
