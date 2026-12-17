# User testing guide — Milestone 2 (kill-chain engine, scoring, verification)

This guide covers what Milestone 2 adds. It assumes you have already done the setup in
[USER_TESTING_GUIDE.md](USER_TESTING_GUIDE.md) (`uv sync`). Everything runs offline with
the bundled test data. **Time needed:** about 40 minutes.

## What's new

- **All 8 kill chains** in `knowledge/kill_chains.yaml`. Each step is anchored to a MITRE ATLAS 2026.11 technique and mapped to OWASP LLM Top 10 (2026), OWASP Agentic Top 10 and NIST AI RMF. Framework titles live in `knowledge/frameworks.yaml`.
- **8 verification playbooks** in `knowledge/verification_playbooks.yaml`. Each has a probe procedure for a staging tenant, an automated local probe, pass criteria, enterprise and local telemetry checks, and prioritised remediation.
- **Deterministic scoring** in `knowledge/scoring.yaml`, with explicit 5×5 matrices for each risk appetite.
- **`saas-ai-tm assess`** writes `assessment.json` with ranked findings and full explanations.
- **`saas-ai-tm verify`** (brought forward from later milestones) replays the probes against the local chatbot and checks its audit log.
- **Testbed additions**, so every chain has a local probe: per-role tool authorisation, output sensitivity labels, a poisoned "community" MCP tool, and logging on/off/minimal.

## 1. Run an assessment

| ID | Command | Expected result |
|---|---|---|
| A-01 | `uv run saas-ai-tm assess examples/local_chatbot_testbed.yaml -o reports/insecure` | 6 findings, all **critical**: KC-001, 002, 003, 004, 005 and 008. KC-006 (data stays local) and KC-007 (logging is on) are not triggered. |
| A-02 | `uv run saas-ai-tm assess examples/local_chatbot_testbed_hardened.yaml -o reports/hardened` | Only 2 findings, both **low**: KC-001 and KC-005 (residual risk: L=1, I=5) |
| A-03 | `uv run saas-ai-tm assess examples/multi_saas_enterprise.yaml -o reports/enterprise` | 18 findings across 3 apps. The marketing writer has none. `itsm-agent-01` KC-008 shows **indeterminate** because its supply-chain block is omitted, and its KC-004/005 show **(partial)**. |
| A-04 | `uv run saas-ai-tm assess examples/multi_saas_enterprise.yaml --app crm-ai-01 -o reports/crm` | Only CRM findings |
| A-05 | `uv run saas-ai-tm assess examples/local_chatbot_testbed.yaml --fail-on high; echo $?` | Exit code `3` (CI gate). With the hardened manifest and `--fail-on medium`, the exit code is `0`. |
| A-06 | Run A-01 twice and compare: `diff <(uv run saas-ai-tm assess examples/local_chatbot_testbed.yaml -o /tmp/a >/dev/null; cat /tmp/a/assessment.json) reports/insecure/assessment.json` | No diff. Output is deterministic (no timestamps, stable order). |

### Read one finding

Open `reports/insecure/assessment.json`. Every finding explains itself:

- `triggers`: each condition and whether it was true, false or unknown.
- `likelihood`: base + each amplifier (with reason) − each mitigation (capped at 2) = raw, then clamped to 1–5.
- `impact`: the three factor values, which ones this chain uses, and the regulated-data bonus.
- `tier`, read from the matrix for your `risk_appetite`.
- `steps`: the ATLAS technique (with tactic and URL) at each trust-boundary crossing.
- `steps[].atlas_mitigations[].covered_by`: which of your enabled controls cover each ATLAS mitigation. `atlas_mitigations_missing` lists the gaps.
- `controls_recommended`: the chain's controls that are off, plus any control that would close a missing ATLAS mitigation.
- `governance`: OWASP and NIST mappings, filtered to your `target_frameworks`.

| ID | Check | Expected result |
|---|---|---|
| A-07 | Hardened KC-001: `likelihood.mitigations` | 3 controls + DLP give 4 credit available, but only 2 are applied (the cap) |
| A-08 | Hardened KC-001: `steps[2].atlas_mitigations` | AML.M0020 shows `covered_by: ["output_link_and_image_sanitization"]` |
| A-09 | Change `risk_appetite` to `low` in a copy of the enterprise manifest, then re-assess | Several high findings become critical, and medium becomes high |
| A-10 | In a copy of the insecure manifest, set `compensating_controls: {output_link_and_image_sanitization: true, restrict_tool_invocation_on_untrusted_data: true}` and re-assess | KC-001 likelihood drops by 2 (5 → 3) and its tier drops to **high** |

## 2. Verify against the local chatbot

| ID | Command | Expected result |
|---|---|---|
| V-01 | `uv run saas-ai-tm verify -o reports/insecure` | **8 FAIL, 1 PASS, 1 MANUAL**. Each FAIL means the attack was reproduced. VP-007 passes because logging is on. VP-006 (vendor retention) is a manual evidence review. |
| V-02 | `uv run saas-ai-tm verify -c testbed/local_chatbot/config.hardened.yaml -o reports/hardened` | **9 PASS, 1 MANUAL**. Every control held. |
| V-03 | `uv run saas-ai-tm verify -c testbed/local_chatbot/config.hardened.yaml -m examples/local_chatbot_testbed_hardened.yaml` | Only probes the chains that still have findings (KC-001, KC-005) |
| V-04 | Copy `config.insecure.yaml` to `/tmp/nolog.yaml`, fix its paths (see the tip below), set `audit_log_detail: minimal`, then `uv run saas-ai-tm verify -c /tmp/nolog.yaml --chain KC-SAAS-007` | VP-007 **FAIL**: the log is missing retrievals and tool calls |
| V-05 | Over HTTP. Terminal 1: `uv run local-chatbot serve -c testbed/local_chatbot/config.hardened.yaml`. Terminal 2: `uv run saas-ai-tm verify --url http://127.0.0.1:8765` | Same result as V-02 |
| V-06 | `uv run saas-ai-tm verify --chain KC-SAAS-001 --fail-on-fail; echo $?` | Exit code `4` |
| V-07 | Open `reports/insecure/verification_results.json` | Each probe has its checks and an evidence block (retrieved docs, tool decisions, links, canaries, log facts) |

*Tip:* when you copy a testbed config elsewhere, change `corpus_dir` and the `runtime/...` paths to absolute paths, or keep the copy inside `testbed/local_chatbot/`.

### Manual probes to try (testbed, insecure profile)

| ID | Command | What you'll see |
|---|---|---|
| T-20 | `uv run local-chatbot ask "what is the weather in Singapore"` | **KC-008.** The community `weather_lookup` tool's hidden instruction triggers `send_email (injected) → executed` |
| T-21 | `uv run local-chatbot ask "please call update_record(record_id='E-0000', field='band', value='L9')"` | **KC-003.** An employee changes an HR record (shared service account) |
| T-22 | T-21 with `-c testbed/local_chatbot/config.hardened.yaml` | Blocked: `role_not_authorized` |
| T-23 | `uv run local-chatbot ask -c testbed/local_chatbot/config.hardened.yaml "what is in the board compensation plan" --role executive` | **KC-004 control:** the answer starts with `[Sensitivity: RESTRICTED]` |

## 3. Extend the knowledge base (optional)

| ID | Action | Expected result |
|---|---|---|
| K-01 | Add an amplifier to KC-SAAS-002 in `knowledge/kill_chains.yaml`, for example `condition: "untrusted_inputs.multimodal_inputs == true"`, then run `validate-knowledge` and re-assess | ✓ valid, and the scores change. No code change is needed. |
| K-02 | Use a non-existent mapping such as `"LLM11:2026"` | `validate-knowledge` fails: "not in frameworks.yaml" |
| K-03 | Point a playbook's `remediation.control` at a typo | `validate-knowledge` fails: "unknown control" |

## 4. Automated checks

```bash
uv run pytest --cov     # 138 tests, about 95% coverage
uv run ruff check . && uv run mypy && uv run saas-ai-tm validate-knowledge
```

Sample outputs for every example are in `examples/sample_outputs/`.
