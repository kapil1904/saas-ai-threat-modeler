#!/usr/bin/env bash
# DEF CON Demo Labs launcher: hacker layout, kiosk mode, one local Ollama model.
# Usage:  bash scripts/defcon.sh                 (only this laptop can open the UI)
#         bash scripts/defcon.sh --share         (visitors' laptops on the same Wi-Fi too)
set -euo pipefail
cd "$(dirname "$0")/.."
MODEL="${MODEL:-llama3.2:3b}"

if ! command -v uv >/dev/null 2>&1; then
  if [[ -x "$HOME/.local/bin/uv" ]]; then
    export PATH="$HOME/.local/bin:$PATH"
  else
    echo "uv is not installed. Run:  curl -LsSf https://astral.sh/uv/install.sh | sh"
    echo "then open a new Terminal window and run this script again."
    exit 1
  fi
fi

echo "== Preparing Python packages =="
uv sync --quiet

echo "== Checking Ollama and the model ($MODEL) =="
if command -v ollama >/dev/null 2>&1; then
  if ! curl -s --max-time 2 http://127.0.0.1:11434/api/tags >/dev/null; then
    echo "Starting the Ollama server..."
    (ollama serve >/tmp/ollama-serve.log 2>&1 &)
    sleep 3
  fi
  if ! ollama list 2>/dev/null | awk '{print $1}' | grep -qx "$MODEL"; then
    echo "Downloading $MODEL (about 2 GB, one time only)..."
    ollama pull "$MODEL"
  fi
  echo "Warming up $MODEL so the first visitor does not wait..."
  curl -s --max-time 120 http://127.0.0.1:11434/api/generate \
    -d "{\"model\":\"$MODEL\",\"prompt\":\"hi\",\"stream\":false,\"keep_alive\":\"4h\"}" >/dev/null || true
else
  echo "Ollama is not installed, so only the simulated model and practice bot will work."
  echo "Install it from https://ollama.com/download and run this script again."
fi

echo "== Starting AI Threat Modeler (hacker + kiosk mode) =="
echo "Tip: press Control+Command+F in the browser for full screen."
exec uv run saas-ai-tm ui --hacker --kiosk --ollama-model "$MODEL" --data-dir data/defcon "$@"
