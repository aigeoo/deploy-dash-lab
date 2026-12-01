#!/usr/bin/env bash
# Benign replay: simulates one normal workday on the deploy dashboard.
# Everything here must succeed on the vulnerable build AND the hardened build,
# and (post-hardening) must not raise any detection alerts.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== benign: lead approves a normal staging deploy =="
DEPLOY=$(curl -sS -X POST -H 'X-API-Key: dev-alice-key-7734' \
    -H 'Content-Type: application/json' \
    -d '{"artifact": "payments-service:1.4.3", "environment": "staging"}' \
    http://127.0.0.1:8080/api/deploys)
DEPLOY_ID=$(echo "$DEPLOY" | python3 -c 'import sys,json; print(json.load(sys.stdin)["deploy_id"])')

curl -sS -X POST -H 'X-API-Key: lead-bob-key-9121' \
    http://127.0.0.1:8080/api/deploys/$DEPLOY_ID/approve
echo

echo "== benign: runner executes the approved deploy =="
curl -sS -X POST -H 'X-Runner-Token: svc-ci-static-token-0001' \
    -H 'Content-Type: application/json' \
    -d "{\"deploy_id\": $DEPLOY_ID}" \
    http://127.0.0.1:8080/api/runner/execute
echo

echo "== benign: runner tails a build log (no injection) =="
curl -sS -H 'X-Runner-Token: svc-ci-static-token-0001' \
    "http://127.0.0.1:8080/api/runner/logs?path=app.log" | cut -c1-200
echo

echo "== benign: runner reads the vault (legitimate use) =="
curl -sS -H 'X-API-Key: lead-bob-key-9121' \
    http://127.0.0.1:8080/api/vault | cut -c1-120
echo

echo "== benign: runner resolves the legit plugin =="
curl -sS -H 'X-Runner-Token: svc-ci-static-token-0001' \
    http://127.0.0.1:8080/api/runner/resolve/deploy-runner-utils
echo
echo "Benign replay complete: all legitimate workflows exercised."
