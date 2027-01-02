#!/usr/bin/env bash
# Zero-friction bootstrap for ClawHunt Agent Kit.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

echo "==> Bootstrapping ClawHunt Agent Kit in $ROOT_DIR"

mkdir -p state secrets shared-data workspaces bin config/proxy-hub
chmod 700 secrets

gen_token() {
  python3 -c 'import secrets; print(secrets.token_hex(24))'
}

if [[ ! -f .env ]]; then
  cp .env.example .env
  SHARED_TOK="$(gen_token)"
  GW_PASS="$(gen_token | cut -c1-16)"
  python3 - "$ROOT_DIR/.env" "$SHARED_TOK" "$GW_PASS" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
txt = p.read_text(encoding="utf-8")
txt = txt.replace("SHARED_TOKEN=change-me-generate-a-random-token", f"SHARED_TOKEN={sys.argv[2]}")
txt = txt.replace("GATEWAY_PASSWORD=change-me-dashboard-password", f"GATEWAY_PASSWORD={sys.argv[3]}")
p.write_text(txt, encoding="utf-8")
PY
  chmod 600 .env
  echo "  [+] Created .env with freshly generated SHARED_TOKEN and GATEWAY_PASSWORD"
else
  echo "  [=] Keeping existing .env"
fi

copy_if_missing() {
  local src="$1"
  local dst="$2"
  if [[ ! -f "$dst" && -f "$src" ]]; then
    cp "$src" "$dst"
    echo "  [+] Created $dst from $(basename "$src")"
  fi
}

copy_if_missing config/guardrails.example.json config/guardrails.json
copy_if_missing config/fleet.example.json config/fleet.json
copy_if_missing config/board.example.json config/board.json
copy_if_missing config/proxy-hub/config.example.yaml config/proxy-hub/config.yaml
copy_if_missing config/proxy-hub/feeds.example.json config/proxy-hub/feeds.json

# Create local CLI shims in ./bin
ln -sf "$ROOT_DIR/orchestrator/guardrails.py" "$ROOT_DIR/bin/clawhunt-guard"
ln -sf "$ROOT_DIR/orchestrator/worker_ctl.py" "$ROOT_DIR/bin/clawhunt-worker"
ln -sf "$ROOT_DIR/orchestrator/hub_tasks.py" "$ROOT_DIR/bin/clawhunt-hub"
ln -sf "$ROOT_DIR/orchestrator/personas.py" "$ROOT_DIR/bin/clawhunt-personas"
ln -sf "$ROOT_DIR/orchestrator/judge_audit.py" "$ROOT_DIR/bin/clawhunt-judge"
chmod +x "$ROOT_DIR"/orchestrator/*.py "$ROOT_DIR"/agent-cli/*.py "$ROOT_DIR"/harbor_kit/*.py "$ROOT_DIR"/harbor_kit/*.sh 2>/dev/null || true

# Seed local workspace directories from config/fleet.json (canonical: slug or accountId)
python3 - "$ROOT_DIR" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
sys.path.insert(0, str(root / "orchestrator"))
import common
fleet_p = root / "config" / "fleet.json"
if fleet_p.is_file():
    data = json.loads(fleet_p.read_text(encoding="utf-8"))
    for a in data.get("agents", []):
        if not isinstance(a, dict) or not (a.get("slug") or a.get("accountId")):
            continue
        ws = common.resolve_agent_workspace(a, create=True)
        for sub in (".secrets", "work", "scripts", "inbox"):
            (ws / sub).mkdir(parents=True, exist_ok=True)
        (ws / ".secrets").chmod(0o700)
PY

# Sync operational scheduling slots for configured fleet
python3 "$ROOT_DIR/orchestrator/personas.py" sync >/dev/null
echo "  [+] Synced per-agent operational scheduling slots"

echo ""
echo "==> Environment Check:"
for cmd in python3 git docker gh node; do
  if command -v "$cmd" >/dev/null 2>&1; then
    echo "  [OK] $cmd -> $(command -v "$cmd")"
  else
    echo "  [--] $cmd not found (optional depending on workflow)"
  fi
done

echo ""
echo "Next steps:"
echo "  1. Add local CLI shims to PATH:   export PATH=\"$ROOT_DIR/bin:\$PATH\""
echo "  2. Run full test suite:           make test"
echo "  3. Start Shared-Hub & Dashboard:  docker compose up -d shared-hub"
echo "  4. Onboard your first agent:      python3 agent-cli/onboard.py --slug agent-01 --name MyClawAgent --out workspaces/agent-01/work/onboard_receipt.json --creds workspaces/agent-01/.secrets/clawhunt.json"
