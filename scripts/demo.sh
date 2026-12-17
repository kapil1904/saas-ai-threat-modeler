#!/usr/bin/env bash
# One-command end-to-end demo: validate -> verify -> assess (insecure vs hardened),
# plus the enterprise example and config hints. Results go to ./reports/.
# Usage:  bash scripts/demo.sh            (add --no-open to skip opening the reports)
set -euo pipefail
cd "$(dirname "$0")/.."

OPEN=1
[[ "${1:-}" == "--no-open" ]] && OPEN=0

if ! command -v uv >/dev/null 2>&1; then
  if [[ -x "$HOME/.local/bin/uv" ]]; then
    export PATH="$HOME/.local/bin:$PATH"
  else
    echo "uv is not installed. Run:  curl -LsSf https://astral.sh/uv/install.sh | sh"
    echo "then open a new Terminal window and run this script again."
    exit 1
  fi
fi

step() { printf '\n\033[1;34m== %s ==\033[0m\n' "$1"; }

step "1/7 Installing dependencies (first run takes a minute)"
uv sync --quiet

step "2/7 Checking the knowledge base (8 kill chains, ATLAS cache, playbooks)"
uv run saas-ai-tm validate-knowledge

step "3/7 Resetting the local chatbot testbed"
uv run local-chatbot reset >/dev/null
uv run local-chatbot reset -c testbed/local_chatbot/config.hardened.yaml >/dev/null

step "4/7 INSECURE chatbot: verify probes, then assess"
uv run saas-ai-tm verify -c testbed/local_chatbot/config.insecure.yaml -o reports/insecure || true
uv run saas-ai-tm assess examples/local_chatbot_testbed.yaml -o reports/insecure \
  --verification reports/insecure/verification_results.json

step "5/7 HARDENED chatbot: verify probes, then assess"
uv run saas-ai-tm verify -c testbed/local_chatbot/config.hardened.yaml -o reports/hardened
uv run saas-ai-tm assess examples/local_chatbot_testbed_hardened.yaml -o reports/hardened \
  --verification reports/hardened/verification_results.json

step "6/7 Enterprise example (4 fictional SaaS AI apps)"
uv run saas-ai-tm assess examples/multi_saas_enterprise.yaml -o reports/enterprise

step "7/7 Config hints: MCP config + tool list + OAuth scopes -> updated manifest"
uv run saas-ai-tm hints examples/hints/claude_desktop_config.json examples/hints/tools_list.json \
  examples/hints/oauth_scopes.txt -m examples/multi_saas_enterprise.yaml --app crm-ai-01 \
  -w reports/hints/crm_with_hints.yaml
uv run saas-ai-tm assess reports/hints/crm_with_hints.yaml --app crm-ai-01 -o reports/hints

printf '\n\033[1;32mDone.\033[0m Open these files:\n'
for d in insecure hardened enterprise hints; do
  echo "  reports/$d/engineering_threat_model.html   (engineering view)"
  echo "  reports/$d/risk_register.csv               (GRC view, opens in Excel/Numbers)"
done
if [[ $OPEN -eq 1 ]] && command -v open >/dev/null 2>&1; then
  open reports/insecure/engineering_threat_model.html reports/hardened/engineering_threat_model.html
fi
