# Changelog

All notable changes to this project are listed here. Versions follow [Semantic Versioning](https://semver.org/).

## [0.3.0] - 2026-12-17

First public release.

### Added
- Hacker mode (`saas-ai-tm ui --hacker`): payload playground, "Attack a model" black-box attack pack
  for any OpenAI-compatible endpoint, kill-chain library and side-by-side demo.
- Kiosk mode (`--kiosk`) with per-visitor sessions and idle reset, for conference demo booths.
- `saas-ai-tm redteam` CLI, Dockerfile and `scripts/defcon.sh`.

## [0.2.0] - 2026-12-15

### Added
- Local web UI: scenarios, dashboard with 5×5 heat map, finding detail pages, live attack demo.

## [0.1.0] - 2026-12-15

### Added
- Capability-driven manifest, MITRE ATLAS v6 sync, 8 kill chains with deterministic scoring.
- Engineering threat model (Markdown/HTML), GRC risk register and framework crosswalk.
- Verification playbooks against the local chatbot testbed, and `hints` from MCP/OAuth configs.
