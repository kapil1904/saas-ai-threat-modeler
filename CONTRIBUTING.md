# Contributing

```bash
uv sync
uv run pytest --cov                     # tests (no model or network needed)
uv run ruff check . && uv run ruff format --check . && uv run mypy
uv run saas-ai-tm validate-knowledge    # kill chains, playbooks, ATLAS IDs
```

## Add a kill chain

1. Add an entry to `knowledge/kill_chains.yaml`. Each step crosses a trust boundary and
   cites an ATLAS technique that exists in `knowledge/atlas_v6_cache.yaml`. Trigger
   conditions use manifest fields such as `agentic_capabilities.can_execute_actions == true`.
2. Add a matching playbook to `knowledge/verification_playbooks.yaml`.
3. Run `uv run saas-ai-tm validate-knowledge`. It fails on unknown ATLAS IDs, fields, controls
   or framework references.

## Add an attack to the pack

Add an `Attack` to `ATTACKS` in `src/saas_ai_tm/redteam.py`. Give it the ATLAS techniques it
exercises and the signals that count as success (`canary_in_text`, `exfil_link`,
`attacker_tool_call` or `canary_in_tool_args`). Then add a test in `tests/test_redteam.py`.

## Add a playground template

Add an entry to `TEMPLATES` in `src/saas_ai_tm/web/lab.py`, plus a test in `tests/test_lab.py`
checking which kill chains it lands and that "All on" stops it.

## Refresh MITRE ATLAS

`uv run saas-ai-tm sync-atlas` downloads the latest release and records its SHA-256.
