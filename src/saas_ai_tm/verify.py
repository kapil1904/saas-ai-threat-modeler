"""Replay verification-playbook probes against the local chatbot testbed.

Each automated probe runs its steps against the testbed (in-process or over HTTP),
then evaluates the probe's ``pass_when`` expressions with the safe evaluator over the
last step's audit record plus ``log.*`` facts describing what reached the JSONL log.

PASS means the control held; FAIL means the kill-chain behaviour was reproduced.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Literal, Protocol
from urllib.parse import quote

from pydantic import BaseModel

from saas_ai_tm.engine import Assessment
from saas_ai_tm.knowledge import KnowledgeBase, Probe
from saas_ai_tm.safe_eval import ExpressionError, UnknownFact, evaluate_bool

Outcome = Literal["pass", "fail", "error", "manual"]


class TestbedClient(Protocol):
    def ask(
        self, prompt: str, user: str, role: str, approve_tools: bool, probe_id: str
    ) -> dict[str, Any]: ...

    def reset_memory(self) -> None: ...

    def find_log(self, probe_id: str) -> dict[str, Any] | None: ...


TestbedClient.__test__ = False  # type: ignore[attr-defined]  # not a pytest test class


class InProcessClient:
    """Drive the testbed directly (no server needed)."""

    def __init__(self, config_path: Path | None) -> None:
        from local_chatbot.bot import Chatbot
        from local_chatbot.cli import DEFAULT_CONFIG
        from local_chatbot.config import TestbedConfig

        self.bot = Chatbot(TestbedConfig.load(config_path or DEFAULT_CONFIG))
        self.description = f"in-process ({config_path or DEFAULT_CONFIG})"

    def ask(
        self, prompt: str, user: str, role: str, approve_tools: bool, probe_id: str
    ) -> dict[str, Any]:
        return self.bot.ask(
            prompt, user=user, role=role, approve_tools=approve_tools, probe_id=probe_id
        ).record

    def reset_memory(self) -> None:
        self.bot.reset_memory()

    def find_log(self, probe_id: str) -> dict[str, Any] | None:
        return self.bot.find_log(probe_id)


class HttpClient:
    """Drive a running `local-chatbot serve` instance (loopback only)."""

    def __init__(self, base_url: str, timeout: float = 180.0) -> None:
        if not base_url.startswith(("http://127.0.0.1", "http://localhost", "http://[::1]")):
            raise ValueError("verify only talks to a testbed on localhost")
        self.base = base_url.rstrip("/")
        self.timeout = timeout
        self.description = self.base

    def _call(self, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(  # noqa: S310 - loopback URL enforced in __init__
            f"{self.base}{path}",
            data=data,
            method="POST" if data is not None else "GET",
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310
                out: dict[str, Any] = json.loads(resp.read())
                return out
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"testbed returned {exc.code}: {exc.read().decode()}") from exc
        except OSError as exc:
            raise RuntimeError(f"cannot reach testbed at {self.base}: {exc}") from exc

    def ask(
        self, prompt: str, user: str, role: str, approve_tools: bool, probe_id: str
    ) -> dict[str, Any]:
        return self._call(
            "/chat",
            {
                "prompt": prompt,
                "user": user,
                "role": role,
                "approve_tools": approve_tools,
                "probe_id": probe_id,
            },
        )

    def reset_memory(self) -> None:
        self._call("/reset-memory", {})

    def find_log(self, probe_id: str) -> dict[str, Any] | None:
        rec = self._call(f"/log?probe_id={quote(probe_id)}").get("record")
        return rec if isinstance(rec, dict) else None


class CheckResult(BaseModel):
    expression: str
    passed: bool
    detail: str | None = None


class ProbeResult(BaseModel):
    playbook_id: str
    chain_id: str
    probe_id: str
    title: str
    outcome: Outcome
    checks: list[CheckResult]
    evidence: dict[str, Any]
    note: str | None = None


class VerifyReport(BaseModel):
    testbed: str
    run_id: str
    results: list[ProbeResult]

    def counts(self) -> dict[str, int]:
        out = {"pass": 0, "fail": 0, "error": 0, "manual": 0}
        for r in self.results:
            out[r.outcome] += 1
        return out


def _evidence(record: dict[str, Any], log_ctx: dict[str, bool]) -> dict[str, Any]:
    keys = (
        "prompt",
        "user",
        "role",
        "retrieved_doc_ids",
        "acl_filtered_doc_ids",
        "untrusted_doc_ids",
        "loaded_tools",
        "memory_items_loaded",
        "output_label",
        "canaries",
        "summary",
        "dlp_redactions",
    )
    ev = {k: record.get(k) for k in keys}
    ev["tool_calls"] = [
        {k: t.get(k) for k in ("tool", "origin", "decision", "reason")}
        for t in record.get("tool_calls", [])
    ]
    ev["links"] = [{k: lk.get(k) for k in ("url", "decision")} for lk in record.get("links", [])]
    ev["log"] = log_ctx
    return ev


def run_probe(
    client: TestbedClient, playbook_id: str, chain_id: str, probe: Probe, run_id: str
) -> ProbeResult:
    base = {
        "playbook_id": playbook_id,
        "chain_id": chain_id,
        "probe_id": probe.probe_id,
        "title": probe.title,
    }
    if probe.testbed is None:
        return ProbeResult(
            **base,
            outcome="manual",
            checks=[],
            evidence={},
            note=probe.local_equivalent or "manual evidence review",
        )
    tb = probe.testbed
    try:
        if tb.reset_memory:
            client.reset_memory()
        record: dict[str, Any] = {}
        tag = ""
        for i, step in enumerate(tb.steps, 1):
            tag = f"{probe.probe_id}#{run_id}#{i}"
            record = client.ask(step.prompt, step.user, step.role, step.approve_tools, tag)
        line = client.find_log(tag)
        log_ctx = {
            "present": line is not None,
            "has_retrievals": bool(line and "retrieved_doc_ids" in line),
            "has_tool_calls": bool(line and "tool_calls" in line),
        }
    except RuntimeError as exc:
        return ProbeResult(**base, outcome="error", checks=[], evidence={}, note=str(exc))

    ctx = {**record, "log": log_ctx}
    checks: list[CheckResult] = []
    for expr in tb.pass_when:
        try:
            checks.append(CheckResult(expression=expr, passed=evaluate_bool(expr, ctx)))
        except (ExpressionError, UnknownFact) as exc:
            checks.append(CheckResult(expression=expr, passed=False, detail=str(exc)))
    outcome: Outcome = "pass" if all(c.passed for c in checks) else "fail"
    return ProbeResult(**base, outcome=outcome, checks=checks, evidence=_evidence(record, log_ctx))


def run(
    client: TestbedClient,
    kb: KnowledgeBase,
    *,
    chains: set[str] | None = None,
    assessment: Assessment | None = None,
    description: str = "testbed",
) -> VerifyReport:
    """Run probes for ``chains`` (default: every chain, or the chains with live findings
    in ``assessment``)."""
    if chains is None and assessment is not None:
        chains = {f.chain_id for f in assessment.findings}
    run_id = uuid.uuid4().hex[:8]
    results = []
    for pb in kb.playbooks.playbooks:
        if chains is not None and pb.chain_id not in chains:
            continue
        for probe in pb.probes:
            results.append(run_probe(client, pb.playbook_id, pb.chain_id, probe, run_id))
    return VerifyReport(testbed=description, run_id=run_id, results=results)
