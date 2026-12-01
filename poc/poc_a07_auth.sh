#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

TOKEN=$(grep '^RUNNER_SERVICE_TOKEN' lab/runner/seeds.env | cut -d= -f2 | tr -d '" ')
echo "== PoC A07: presenting the repository-seeded CI token as a runner =="
LOG=$(curl -sS -H "X-Runner-Token: $TOKEN" http://127.0.0.1:8080/api/runner/logs?path=app.log)
echo "$LOG" | cut -c1-100
echo
echo "== PoC A07: token reuse for /api/runner/resolve =="
CODE=$(curl -sS -o /dev/null -w '%{http_code}' \
    -H "X-Runner-Token: $TOKEN" \
    http://127.0.0.1:8080/api/runner/resolve/deploy-runner-utils)
echo "HTTP $CODE"
if [ "$CODE" = "200" ] && printf '%s' "$LOG" | grep -q '"log"'; then
    echo "PoC A07: static repo-seeded token accepted as runner identity: SUCCESS"
else
    echo "PoC A07: static token rejected (hardened)"; exit 1
fi
