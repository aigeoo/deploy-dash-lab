#!/usr/bin/env bash
# Wait until the dashboard reports healthy.
set -euo pipefail

for _ in $(seq 1 30); do
    if curl -fsS http://127.0.0.1:8080/healthz >/dev/null 2>&1; then
        echo "dashboard healthy"
        exit 0
    fi
    sleep 1
done
echo "dashboard did not become healthy" >&2
exit 1
