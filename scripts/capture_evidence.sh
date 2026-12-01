#!/usr/bin/env bash
# Capture evidence for the current lab state into evidence/<label>/.
set -euo pipefail
cd "$(dirname "$0")/.."

LABEL=${1:?usage: capture_evidence.sh <before|after>}
OUT="evidence/$LABEL"
mkdir -p "$OUT"

echo "== capturing evidence to $OUT =="

python3 tests/verify.py --profile "$([ "$LABEL" = before ] && echo vulnerable || echo hardened)" \
    > "$OUT/verify_output.txt" 2>&1 || true

docker compose logs dashboard > "$OUT/dashboard_logs.txt" 2>&1 || true
docker compose logs runner > "$OUT/runner_logs.txt" 2>&1 || true

docker compose exec -T dashboard python3 -c \
    "import sqlite3; c=sqlite3.connect('/var/lib/dashboard/app.db'); \
     print('\n'.join(str(r) for r in c.execute('select * from audit_log')))" \
    > "$OUT/audit_log.txt" 2>&1 || true

docker compose exec -T dashboard python3 -c \
    "import sqlite3; c=sqlite3.connect('/var/lib/dashboard/app.db'); \
     print('\n'.join(str(r) for r in c.execute('select id,artifact,environment,status,proposed_by,approved_by from deploys')))" \
    > "$OUT/deploys.txt" 2>&1 || true

echo "evidence captured: $OUT"
