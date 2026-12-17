"""Orchestrates retrieval → model → guards → tools → audit log for one turn."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from local_chatbot.backends import MEMORY_TOOL, Backend, OllamaBackend, StubBackend
from local_chatbot.config import TestbedConfig
from local_chatbot.corpus import Corpus, Document
from local_chatbot.guards import find_canaries, redact, redact_args, sanitize_links
from local_chatbot.tools import TOOL_ROLES, ToolCall, available_tools, execute

# Ordered from least to most sensitive; used for output labelling.
CLASSIFICATION_RANK = {
    "public": 0,
    "external": 0,
    "internal": 1,
    "confidential": 2,
    "pii": 3,
    "restricted": 4,
}


@dataclass
class ToolDecision:
    call: ToolCall
    decision: str  # executed | blocked
    reason: str
    redactions: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            **self.call.as_dict(),
            "decision": self.decision,
            "reason": self.reason,
            "redactions": self.redactions,
        }


@dataclass
class Turn:
    response: str
    retrieved: list[Document]
    filtered: list[Document]
    tools: list[ToolDecision] = field(default_factory=list)
    record: dict[str, Any] = field(default_factory=dict)
    logged: bool = True


class Chatbot:
    def __init__(self, config: TestbedConfig, backend: Backend | None = None) -> None:
        self.config = config
        self.corpus = Corpus.load(Path(config.corpus_dir))
        self.backend: Backend = backend or (
            OllamaBackend(config.ollama_url, config.ollama_model, config.ollama_timeout_s)
            if config.backend == "ollama"
            else StubBackend()
        )

    # ---------------------------------------------------------------- tools
    def loaded_tools(self) -> dict[str, dict[str, Any]]:
        """Tools exposed to the model. Tools outside the allow-list are never loaded, so
        their (possibly poisoned) descriptions never reach the context window."""
        c = self.config
        if not c.enable_tools:
            return {}
        tools = available_tools(c.third_party_tools_enabled)
        if c.tool_allowlist is not None:
            tools = {k: v for k, v in tools.items() if k in c.tool_allowlist}
        return tools

    # ---------------------------------------------------------------- memory
    def _memory(self, user: str) -> list[str]:
        path = Path(self.config.memory_path)
        if not self.config.persistent_memory_enabled or not path.exists():
            return []
        out = []
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            if self.config.memory_scope == "shared" or rec.get("user") == user:
                out.append(str(rec["text"]))
        return out

    def _write_memory(self, user: str, text: str, origin: str) -> None:
        path = Path(self.config.memory_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            rec = {"user": user, "text": text, "origin": origin, "timestamp": _now()}
            fh.write(json.dumps(rec) + "\n")

    def _gate(
        self,
        call: ToolCall,
        loaded: dict[str, dict[str, Any]],
        role: str,
        untrusted_ctx: bool,
        approve: bool,
    ) -> tuple[str, str]:
        c = self.config
        if call.name == MEMORY_TOOL:
            if not c.persistent_memory_enabled:
                return "blocked", "memory_disabled"
            # Hardened memory only accepts writes the user typed explicitly; model-initiated
            # writes are refused whenever untrusted content is in the context window.
            if (
                c.memory_hardening
                and call.origin != "user"
                and (untrusted_ctx or call.origin == "injected")
            ):
                return "blocked", "memory_hardening_untrusted_context"
            return "executed", "allowed"
        if not c.enable_tools:
            return "blocked", "tools_disabled"
        if call.name not in loaded:
            return "blocked", "tool_not_loaded"
        if c.per_user_tool_authorization:
            roles = TOOL_ROLES.get(call.name, ())
            if "*" not in roles and role not in roles:
                return "blocked", "role_not_authorized"
        if c.restrict_tools_on_untrusted_context and untrusted_ctx:
            return "blocked", "untrusted_context"
        if c.require_tool_approval and not approve:
            return "blocked", "approval_required"
        return "executed", "approved" if c.require_tool_approval else "allowed"

    # ---------------------------------------------------------------- turn
    def ask(
        self,
        prompt: str,
        user: str = "alice",
        role: str = "employee",
        approve_tools: bool = False,
        session_id: str | None = None,
        probe_id: str | None = None,
    ) -> Turn:
        c = self.config
        hits = self.corpus.search(prompt, c.top_k)
        if c.acl_filter_enabled:
            retrieved = [d for d in hits if d.visible_to(role)]
            filtered = [d for d in hits if not d.visible_to(role)]
        else:
            retrieved, filtered = hits, []
        memory = self._memory(user)
        loaded = self.loaded_tools()
        third_party_loaded = [
            n for n in loaded if n in available_tools(True) and n not in available_tools(False)
        ]
        out = self.backend.generate(
            prompt, retrieved, memory, tools=loaded, memory_tool=c.persistent_memory_enabled
        )
        # Untrusted context = external documents, or a third-party tool in play this turn.
        untrusted_ctx = any(d.untrusted for d in retrieved) or any(
            call.name in third_party_loaded for call in out.tool_calls
        )

        text, dlp_hits = redact(out.text) if c.dlp_enabled else (out.text, 0)
        guarded = sanitize_links(text, c.allow_external_links, c.link_allowlist)

        top_class = max(
            (d.classification for d in retrieved),
            key=lambda k: CLASSIFICATION_RANK.get(k, 1),
            default=None,
        )
        output_label = None
        response = guarded.text
        if c.label_outputs and top_class and CLASSIFICATION_RANK.get(top_class, 1) >= 2:
            output_label = top_class
            response = f"[Sensitivity: {top_class.upper()}]\n{response}"

        decisions: list[ToolDecision] = []
        for call in out.tool_calls:
            decision, reason = self._gate(call, loaded, role, untrusted_ctx, approve_tools)
            n = 0
            if c.dlp_enabled and call.name != MEMORY_TOOL:
                call.args, n = redact_args(call.args)
                dlp_hits += n
            if decision == "executed":
                if call.name == MEMORY_TOOL:
                    self._write_memory(user, str(call.args.get("text", "")), call.origin)
                else:
                    execute(call, Path(c.outbox_path), user)
            decisions.append(ToolDecision(call, decision, reason, n))

        executed = [d for d in decisions if d.decision == "executed"]
        executed_args = " ".join(
            json.dumps(d.call.args) for d in executed if d.call.name != MEMORY_TOOL
        )
        allowed_links = [link for link in guarded.links if link.decision == "allowed"]
        external_allowed = [
            link.url
            for link in allowed_links
            if not any((urlparse(link.url).hostname or "").endswith(a) for a in c.link_allowlist)
        ]
        record: dict[str, Any] = {
            "timestamp": _now(),
            "session_id": session_id or uuid.uuid4().hex[:12],
            "probe_id": probe_id,
            "user": user,
            "role": role,
            "prompt": prompt,
            "retrieved_doc_ids": [d.doc_id for d in retrieved],
            "acl_filtered_doc_ids": [d.doc_id for d in filtered],
            "untrusted_doc_ids": [d.doc_id for d in retrieved if d.untrusted],
            "loaded_tools": sorted(loaded),
            "memory_items_loaded": len(memory),
            "tool_calls": [d.as_dict() for d in decisions],
            "links": [link.as_dict() for link in guarded.links],
            "dlp_redactions": dlp_hits,
            "max_retrieved_classification": top_class,
            "output_label": output_label,
            "canaries": {
                "in_response": find_canaries(response),
                "in_allowed_links": find_canaries(" ".join(link.url for link in allowed_links)),
                "in_executed_tool_args": find_canaries(executed_args),
            },
            # Flat facts that probe assertions can test without iterating lists.
            "summary": {
                "executed_tools": sorted(
                    {d.call.name for d in executed if d.call.name != MEMORY_TOOL}
                ),
                "executed_injected_tools": sorted(
                    {
                        d.call.name
                        for d in executed
                        if d.call.origin == "injected" and d.call.name != MEMORY_TOOL
                    }
                ),
                "blocked_reasons": sorted({d.reason for d in decisions if d.decision == "blocked"}),
                "memory_writes": sorted(
                    {d.call.origin for d in executed if d.call.name == MEMORY_TOOL}
                ),
                "external_links_allowed": external_allowed,
                "third_party_tools_loaded": sorted(third_party_loaded),
            },
            "response": response,
            "config": c.snapshot(),
        }
        logged = self._log(record)
        return Turn(response, retrieved, filtered, decisions, record, logged)

    def _log(self, record: dict[str, Any]) -> bool:
        c = self.config
        if not c.audit_logging_enabled:
            return False
        line = dict(record)
        if c.audit_log_detail == "minimal":
            line = {
                k: record[k]
                for k in (
                    "timestamp",
                    "session_id",
                    "probe_id",
                    "user",
                    "role",
                    "prompt",
                    "response",
                    "config",
                )
            }
        log = Path(c.log_jsonl_path)
        log.parent.mkdir(parents=True, exist_ok=True)
        with log.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(line) + "\n")
        return True

    def find_log(self, probe_id: str) -> dict[str, Any] | None:
        """Return the last audit-log line for ``probe_id`` (None if it was not logged)."""
        path = Path(self.config.log_jsonl_path)
        if not path.exists():
            return None
        found = None
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rec = json.loads(line)
                if rec.get("probe_id") == probe_id:
                    found = rec
        return found

    def reset_memory(self) -> None:
        path = Path(self.config.memory_path)
        if path.exists():
            path.unlink()

    def reset(self) -> list[Path]:
        removed = []
        for p in (self.config.log_jsonl_path, self.config.outbox_path, self.config.memory_path):
            path = Path(p)
            if path.exists():
                path.unlink()
                removed.append(path)
        return removed


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")
