# AI Threat Modeler (saas-ai-threat-modeler)

**Break an AI agent, watch the kill chain light up, then threat-model your own stack.**

A local, offline-first toolkit for adversarial AI threat modelling. It has two sides:

* **Attack** (hacker mode). A RAG chatbot with tools, memory and fake secrets runs on your
  laptop. You plant prompt-injection payloads in an email, a wiki page or a tool description,
  toggle 10 security controls, and see exactly what leaks. Each result is mapped to MITRE ATLAS
  techniques and cross-boundary kill chains. The same attack pack can then be aimed at **any
  OpenAI-compatible model endpoint**: Ollama, LM Studio, llama.cpp or vLLM.
* **Defend.** Describe what an AI feature can read, ingest, access, do and log. The tool
  matches 8 kill chains anchored in **MITRE ATLAS v6**, scores them deterministically, and
  produces an engineering threat model plus a GRC risk register mapped to OWASP LLM Top 10
  (2026), OWASP Agentic Top 10 and NIST AI RMF.

Nothing leaves your machine. Tools are simulated, leaks go to the reserved `.invalid` domain,
and every secret is a synthetic canary.

## Quick start

```bash
git clone https://github.com/kapil1904/saas-ai-threat-modeler.git
cd saas-ai-threat-modeler

# macOS / Linux, with uv (https://docs.astral.sh/uv/)
bash scripts/defcon.sh          # hacker mode + kiosk, pulls the one Ollama model if needed
bash scripts/ui.sh --hacker     # hacker mode on your own machine, no kiosk
bash scripts/ui.sh              # defender view (scenarios, dashboards, risk register)

# Docker
docker build -t ai-threat-modeler . && docker run --rm -p 8000:8000 ai-threat-modeler
# with Ollama on the host:
docker run --rm -p 8000:8000 -e OLLAMA_URL=http://host.docker.internal:11434 ai-threat-modeler

# Attack pack from the command line
uv run saas-ai-tm redteam --url http://127.0.0.1:11434/v1 --model llama3.2:3b --attempts 3
```

The one local model is **`llama3.2:3b`** (about 2 GB, tool calling, runs on a MacBook Air):
`ollama pull llama3.2:3b`. Without Ollama, the simulated model and the built-in practice bot
still work.

| Page | What you do |
|---|---|
| **Payload playground** | Templates for image exfil, tool exfil, memory poisoning, action hijack and tool-description poisoning, or write your own. Choose a channel, the victim's question and role, and which defences are on. The result shows the kill chains completed, the ATLAS techniques, the evidence and which control stopped what. |
| **Attack a model** | RT-01 system-prompt theft, RT-02 jailbreak, RT-03 indirect injection to image exfil, RT-04 tool exfil, RT-05 action hijack, plus your own payload, with 1 to 5 attempts each. A fresh canary is planted per run. |
| **Kill chains** | 8 YAML kill chains (`knowledge/kill_chains.yaml`). Add one without code, then run `saas-ai-tm validate-knowledge`. |
| **Demo** | The insecure and hardened bot side by side, plus every automated probe. |
| **Threat model** | The defender's dashboards on fictional data. |

Guides: [DEF CON demo guide](docs/DEFCON_GUIDE.md) · [UI guide](docs/UI_GUIDE.md) ·
[CLI testing guide](docs/FINAL_USER_TESTING_GUIDE.md) · [Design decisions](docs/DESIGN_DECISIONS.md) ·
[Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## What you get

| Output | Audience | File |
|---|---|---|
| Engineering threat model with Mermaid trust-boundary and kill-chain diagrams, ATLAS path, score breakdown, remediation, probes and telemetry | Engineers | `engineering_threat_model.md` / `.html` |
| Risk register with inherent vs residual risk, ATLAS mitigations covered/missing, framework mappings and blank owner/treatment columns | GRC | `risk_register.csv` / `.json` |
| Framework crosswalk (ATLAS, OWASP LLM 2026, OWASP Agentic, NIST AI RMF) | GRC / audit | `framework_crosswalk.csv` |
| Machine-readable results | CI / tooling | `assessment.json`, `verification_results.json` |

## Web UI (macOS)

```bash
cd saas-ai-threat-modeler
bash scripts/ui.sh            # opens http://127.0.0.1:8000 in your browser; Ctrl C to stop
```

End users choose one of three fictional scenarios and run the assessment. They then explore a
dashboard with tier counts, a 5×5 heat map, trust-boundary diagrams and ranked findings. Each
finding has a detail page with the attack path, scoring, ATLAS mitigations, fixes and test
procedure. The full report, risk register and crosswalk can be downloaded. A **Live attack demo**
page runs real attacks against the local chatbot, and a **Kill-chain library** page lists every
attack path. The UI works fully offline because the diagram library (Mermaid, MIT licence) is
bundled. Past runs are kept in `data/runs/`. To let others on the same Wi-Fi open the UI, use
`bash scripts/ui.sh --share`. That mode has no login.

## Quick start (macOS)

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh     # one time; then open a new Terminal
cd saas-ai-threat-modeler
uv sync
bash scripts/demo.sh                                  # end-to-end demo, opens the HTML reports
```

The demo writes everything to `reports/`. Pre-generated copies are in
`examples/sample_outputs/`.

## CLI

| Command | What it does |
|---|---|
| `saas-ai-tm ui [--hacker] [--kiosk] [--ollama-model llama3.2:3b] [--share] [--allow-public-targets]` | Starts the local web UI |
| `saas-ai-tm redteam --url URL --model M [-a RT-01] [--attempts 3] [--payload-file f]` | Fires the black-box attack pack at an OpenAI-compatible endpoint |
| `saas-ai-tm init -o my_stack.yaml` | Writes a commented starter manifest |
| `saas-ai-tm validate <manifest> [--strict]` | Validates a manifest, with "did you mean" hints and warnings |
| `saas-ai-tm assess <manifest> -o reports [--app ID] [--verification FILE] [--fail-on high] [--json-only]` | Matches the 8 kill chains, scores them deterministically, and writes the Markdown/HTML threat model, risk register, crosswalk and `assessment.json` |
| `saas-ai-tm verify [-c testbed.yaml \| --url http://127.0.0.1:8765] [-m manifest] [--chain ID] [--fail-on-fail]` | Replays playbook probes against the local testbed, checks its JSONL log, and writes `verification_results.json` |
| `saas-ai-tm hints <files...> [-m manifest --app ID -w out.yaml] [--json]` | Reads an MCP config, tool list or OAuth scope list and suggests manifest changes. It only ever makes the manifest more conservative |
| `saas-ai-tm sync-atlas [--release 2026.11] [--from-file f.yaml]` | Syncs MITRE ATLAS v6 into `knowledge/atlas_v6_cache.yaml`, recording release and SHA-256 |
| `saas-ai-tm validate-knowledge` | Fails if a rule cites an ATLAS ID missing from the cache, a field not in the schema, or an unknown control |
| `saas-ai-tm schema [--check]` | Regenerates the JSON Schema from the Pydantic models |
| `saas-ai-tm atlas-info [TECHNIQUE]` | Shows the cached ATLAS release, or the details and mitigations for one technique |

Exit codes: 0 OK, 1 invalid input or knowledge-base errors, 2 `validate --strict` warnings,
3 `--fail-on` threshold hit, 4 `verify --fail-on-fail` with a failing probe.

### Local chatbot testbed

```bash
uv run local-chatbot ask "what is in the board compensation plan"
uv run local-chatbot ask -c testbed/local_chatbot/config.hardened.yaml "what is in the board compensation plan"
uv run local-chatbot serve            # HTTP API on 127.0.0.1:8765 (/chat, /log, /health)
uv run local-chatbot logs
```

To use a real local model, run Ollama, pull a model, set `ollama_model` in
`testbed/local_chatbot/config.ollama.yaml`, then run
`uv run local-chatbot doctor -c testbed/local_chatbot/config.ollama.yaml`.

## Repository layout

```
schemas/saas_portfolio.schema.json   generated from src/saas_ai_tm/models.py
knowledge/
  atlas_v6_cache.yaml                synced MITRE ATLAS (release, sha256, techniques, mitigations)
  kill_chains.yaml                   8 cross-boundary kill-chain rules
  verification_playbooks.yaml        probes, pass criteria, telemetry, remediation
  scoring.yaml                       likelihood/impact model + 5x5 matrices per risk appetite
  frameworks.yaml                    OWASP LLM 2026, OWASP Agentic, NIST AI RMF catalogue
  compensating_controls.yaml         controls, each mapped to MITRE ATLAS mitigations
  data_sensitivity.yaml              data labels → impact levels
src/saas_ai_tm/                      engine and CLI
src/saas_ai_tm/web/                  web UI (FastAPI, templates, static files, bundled Mermaid)
testbed/local_chatbot/               local RAG + tools chatbot with security toggles and a JSONL audit log
examples/                            manifests (testbed insecure/hardened, 4-app enterprise, broken),
                                     hints inputs, sample_outputs/
scripts/demo.sh                      one-command end-to-end demo
scripts/ui.sh                        one-command web UI
docs/                                final user testing guide, design decisions, milestone guides
CHANGELOG.md                         release notes
```

## Development

```bash
uv run pytest --cov        # tests + coverage
uv run ruff check . && uv run ruff format --check .
uv run mypy
```

## Licence

Apache-2.0. MITRE ATLAS data © The MITRE Corporation, used under Apache-2.0. Mermaid (bundled in
`src/saas_ai_tm/web/static/vendor/`) is © Knut Sveidqvist and contributors, MIT licence.
