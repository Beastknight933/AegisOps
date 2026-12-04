#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ -f .env ]]; then
  set -a
  # shellcheck disable=SC1091
  source .env
  set +a
fi

mkdir -p .aegisops/logs

echo "[1/5] Initializing synthetic payment-service repo & 6,800-line logs..."
python3 scripts/init_demo_repo.py

echo "[2/5] Starting observability-mcp (:8792), git-deploy-mcp (:8793), local_zep_memory (:8794)..."
python3 mcp_servers/observability_mcp/server.py > .aegisops/logs/obs-mcp.log 2>&1 &
OBS_PID=$!
python3 mcp_servers/git_deploy_mcp/server.py > .aegisops/logs/git-mcp.log 2>&1 &
GIT_PID=$!
python3 services/local_zep_memory/server.py > .aegisops/logs/zep-mem.log 2>&1 &
ZEP_PID=$!

cleanup() {
  echo "Stopping AegisOps background processes..."
  kill "${WEB_PID:-}" "${TFG_PID:-}" "$OBS_PID" "$GIT_PID" "$ZEP_PID" 2>/dev/null || true
}
trap cleanup EXIT

echo "[3/5] Starting TrueForge server (:8790)..."
HOST=127.0.0.1 OUTBOUND_URL_ALLOWED_HOSTS='["localhost","127.0.0.1"]' \
  npx --yes @truefoundry/trueforge@latest --port 8790 > .aegisops/logs/trueforge.log 2>&1 &
TFG_PID=$!

echo "[4/5] Bootstrapping TrueForge providers, MCPs, Memory, Skills & aegisops-sre agent..."
node scripts/bootstrap_trueforge.mjs

if [[ "${NO_WEB:-0}" != "1" ]]; then
  echo "[5/5] Starting AegisOps Web Command Center (:5173)..."
  npm --workspace=apps/web run dev > .aegisops/logs/web.log 2>&1 &
  WEB_PID=$!
  echo "Command Center UI : http://localhost:5173"
fi

echo "TrueForge Chat UI : http://localhost:8790"
echo "Run SDK CLI Demo  : npm run demo"
wait
