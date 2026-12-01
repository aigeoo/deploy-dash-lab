#!/usr/bin/env bash
# Build the legitimate plugin tarball that ships with the lab.
# The tarball is created at image-build time by the dashboard Dockerfile, so
# this script exists to regenerate it deterministically after edits.
set -euo pipefail
cd "$(dirname "$0")/.."

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

mkdir -p "$stage/deploy-runner-utils"
cat > "$stage/deploy-runner-utils/hook.sh" <<'EOF'
#!/usr/bin/env bash
echo "[deploy-runner-utils] running standard pre-deploy checks"
EOF
chmod +x "$stage/deploy-runner-utils/hook.sh"

mkdir -p lab/dashboard/seed
tar -czf lab/dashboard/seed/deploy-runner-utils.tar.gz -C "$stage" deploy-runner-utils
echo "seed plugin regenerated: lab/dashboard/seed/deploy-runner-utils.tar.gz"
