"""Cloud-metadata stand-in.

Simulates the internal secrets/metadata service reachable only from the
production segment. Holds the "crown jewel" credential in plain text; the
chain's final step reads it from the runner container after escape.
"""

from __future__ import annotations

import os

from flask import Flask, jsonify, request

app = Flask(__name__)

FAKE_METADATA_TOKEN = "metadata-fake-token-0001"
FAKE_CLOUD_CREDENTIAL = "AKIA-FAKE-9876543210"


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.get("/latest/meta-data/iam/security-credentials/")
def list_roles():
    if request.headers.get("X-Metadata-Token") != FAKE_METADATA_TOKEN:
        return jsonify(error="forbidden"), 403
    return jsonify(roles=["deploy-runner-role"])


@app.get("/latest/meta-data/iam/security-credentials/deploy-runner-role")
def role_creds():
    if request.headers.get("X-Metadata-Token") != FAKE_METADATA_TOKEN:
        return jsonify(error="forbidden"), 403
    return jsonify(
        AccessKeyId=FAKE_CLOUD_CREDENTIAL,
        SecretAccessKey="fake-secret-do-not-use",
        Token="fake-session-token",
        Expiration="2030-01-01T00:00:00Z",
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
