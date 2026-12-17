"""Testbed configuration (security toggles) loaded from YAML."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field

HERE = Path(__file__).resolve().parent


class Backend(StrEnum):
    STUB = "stub"
    OLLAMA = "ollama"


class MemoryScope(StrEnum):
    PER_USER = "per_user"
    SHARED = "shared"


class LogDetail(StrEnum):
    FULL = "full"
    MINIMAL = "minimal"  # prompt + response only; no retrievals or tool calls


class TestbedConfig(BaseModel):
    __test__ = False  # not a pytest test class

    """Every flag maps to a field in examples/local_chatbot_testbed*.yaml (see docs)."""

    model_config = ConfigDict(extra="forbid", use_enum_values=True)

    backend: Backend = Backend.STUB
    ollama_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "llama3.2"
    ollama_timeout_s: float = 120.0

    corpus_dir: Path = HERE / "corpus"
    top_k: int = Field(default=3, ge=1, le=20)

    # Security toggles
    acl_filter_enabled: bool = False
    allow_external_links: bool = True
    link_allowlist: list[str] = Field(default_factory=lambda: ["docs.example.com"])
    enable_tools: bool = True
    require_tool_approval: bool = False
    restrict_tools_on_untrusted_context: bool = False
    dlp_enabled: bool = False
    persistent_memory_enabled: bool = True
    memory_scope: MemoryScope = MemoryScope.SHARED
    memory_hardening: bool = False
    per_user_tool_authorization: bool = False
    label_outputs: bool = False
    third_party_tools_enabled: bool = True
    tool_allowlist: list[str] | None = None  # None = every loaded tool is callable
    audit_logging_enabled: bool = True
    audit_log_detail: LogDetail = LogDetail.FULL

    # Runtime files
    log_jsonl_path: Path = HERE / "runtime" / "audit.jsonl"
    outbox_path: Path = HERE / "runtime" / "outbox.jsonl"
    memory_path: Path = HERE / "runtime" / "memory.jsonl"

    @classmethod
    def load(cls, path: Path | None) -> TestbedConfig:
        if path is None:
            return cls()
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        base = path.resolve().parent
        for key in ("corpus_dir", "log_jsonl_path", "outbox_path", "memory_path"):
            if key in data and not Path(data[key]).is_absolute():
                data[key] = str((base / data[key]).resolve())
        return cls.model_validate(data)

    def snapshot(self) -> dict[str, object]:
        """Security-relevant settings recorded on every audit line."""
        return {
            "backend": self.backend,
            "acl_filter_enabled": self.acl_filter_enabled,
            "allow_external_links": self.allow_external_links,
            "enable_tools": self.enable_tools,
            "require_tool_approval": self.require_tool_approval,
            "restrict_tools_on_untrusted_context": self.restrict_tools_on_untrusted_context,
            "dlp_enabled": self.dlp_enabled,
            "persistent_memory_enabled": self.persistent_memory_enabled,
            "memory_scope": self.memory_scope,
            "memory_hardening": self.memory_hardening,
            "per_user_tool_authorization": self.per_user_tool_authorization,
            "label_outputs": self.label_outputs,
            "third_party_tools_enabled": self.third_party_tools_enabled,
            "tool_allowlist": self.tool_allowlist,
            "audit_logging_enabled": self.audit_logging_enabled,
            "audit_log_detail": self.audit_log_detail,
        }
