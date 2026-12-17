#!/usr/bin/env bash
# Start the AI Threat Modeler web UI and open it in your browser.
# Usage:  bash scripts/ui.sh            (add --share to let others on your Wi-Fi open it)
set -euo pipefail
cd "$(dirname "$0")/.."

if ! command -v uv >/dev/null 2>&1; then
  if [[ -x "$HOME/.local/bin/uv" ]]; then
    export PATH="$HOME/.local/bin:$PATH"
  else
    echo "uv is not installed. Run:  curl -LsSf https://astral.sh/uv/install.sh | sh"
    echo "then open a new Terminal window and run this script again."
    exit 1
  fi
fi

echo "Preparing (the first run downloads packages and takes about a minute)..."
uv sync --quiet
exec uv run saas-ai-tm ui "$@"
