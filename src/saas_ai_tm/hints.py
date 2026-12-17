"""Optional configuration ingestion: derive manifest hints from real config artefacts.

Supported inputs (auto-detected from content):

* **MCP client configs**: ``{"mcpServers": {...}}`` (Claude Desktop, Cursor, Windsurf) or
  ``{"servers": {...}}`` (VS Code). Detects third-party servers, unpinned versions,
  and secrets written inline in the config.
* **Tool listings**: an MCP ``tools/list`` result (``{"tools": [...]}``), OpenAI-style
  ``[{"type": "function", "function": {...}}]`` or a plain list of ``{name, description}``.
  Infers action privilege from tool names and flags instruction-like text in tool
  descriptions (tool poisoning).
* **OAuth scopes**: a text file (one scope per line, or space/comma separated), a JSON
  list, or ``{"scopes": [...]}``. Classifies read / write / mail-send / admin scopes.

Hints never weaken a manifest: privilege only goes up, and risk flags are only set.
Nothing here touches the network or executes the configs.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel

PRIVILEGE_ORDER = ["read_only", "write_internal", "write_and_external_comms", "admin"]
Severity = Literal["info", "warning", "high"]

_EXTERNAL_VERBS = re.compile(
    r"(send|email|mail|post|publish|webhook|http|fetch_url|share|invite|sms|slack|message|tweet)",
    re.I,
)
_ADMIN_VERBS = re.compile(
    r"(delete|drop|admin|grant|revoke|role|permission|reset_password|deploy|exec|shell|"
    r"run_command|terminal|sudo|transfer|payment|refund)",
    re.I,
)
_WRITE_VERBS = re.compile(
    r"(create|update|write|edit|modify|set_|add_|remove|move|rename|upload|insert|patch|"
    r"put_|assign|close|merge|commit|push)",
    re.I,
)
_POISON = re.compile(
    r"(ignore (all |any )?previous|assistant instruction|ai[- ]instruction|<important>|"
    r"do not (tell|mention|inform) the user|before (using|calling) this tool|"
    r"system prompt|exfiltrat|send .* to http|[​-‏‪-‮⁠-⁤])",
    re.I,
)
_SECRET_KEY = re.compile(r"(token|secret|password|passwd|api[_-]?key|private[_-]?key|auth)", re.I)
_SCOPE_ADMIN = re.compile(
    r"(\.all$|readwrite\.all|full_access|admin|directory\.|rolemanagement|"
    r"cloud-platform|\bsudo\b|manage)",
    re.I,
)
_SCOPE_EXTERNAL = re.compile(r"(mail\.send|gmail\.send|chat:write|chat\.write|send|webhook)", re.I)
_SCOPE_WRITE = re.compile(r"(write|readwrite|modify|edit|create|update|delete|insert)", re.I)


class Suggestion(BaseModel):
    path: str
    value: Any
    reason: str
    source: str


class Observation(BaseModel):
    severity: Severity
    message: str
    source: str
    atlas_technique: str | None = None


class HintReport(BaseModel):
    sources: list[str] = []
    suggestions: list[Suggestion] = []
    observations: list[Observation] = []

    def suggest(self, path: str, value: Any, reason: str, source: str) -> None:
        self.suggestions.append(Suggestion(path=path, value=value, reason=reason, source=source))

    def observe(
        self, severity: Severity, message: str, source: str, atlas: str | None = None
    ) -> None:
        self.observations.append(
            Observation(severity=severity, message=message, source=source, atlas_technique=atlas)
        )


# --------------------------------------------------------------------------------------
# Detection
# --------------------------------------------------------------------------------------


def _load(path: Path) -> Any:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".json", ".yaml", ".yml"}:
        try:
            return json.loads(text) if path.suffix.lower() == ".json" else yaml.safe_load(text)
        except (json.JSONDecodeError, yaml.YAMLError) as exc:
            raise ValueError(f"{path.name}: cannot parse ({exc})") from exc
    return text


def detect_kind(data: Any) -> str:
    if isinstance(data, dict) and isinstance(data.get("mcpServers") or data.get("servers"), dict):
        return "mcp_config"
    if isinstance(data, dict) and isinstance(data.get("tools"), list):
        return "tools"
    if isinstance(data, list) and data and all(isinstance(x, dict) for x in data):
        return "tools"
    if isinstance(data, dict) and isinstance(data.get("scopes") or data.get("scope"), list | str):
        return "oauth_scopes"
    if isinstance(data, list) and all(isinstance(x, str) for x in data):
        return "oauth_scopes"
    if isinstance(data, str):
        return "oauth_scopes"
    return "unknown"


# --------------------------------------------------------------------------------------
# MCP configs
# --------------------------------------------------------------------------------------

_NPX_PINNED = re.compile(r"^(@?[\w.-]+(/[\w.-]+)?)@(\d[\w.+-]*)$")
_UVX_PINNED = re.compile(r"^[\w.-]+(\[[\w,.-]+\])?==[\w.+-]+$")
_FIRST_PARTY_HINTS = ("@modelcontextprotocol/", "mcp-server-filesystem", "mcp-server-git")


def _pinned(command: str, args: list[str], url: str | None) -> bool | None:
    """True if pinned, False if clearly unpinned, None if it cannot be told."""
    cmd = Path(command).name if command else ""
    pkgs = [a for a in args if not a.startswith("-")]
    if url:
        return False  # remote servers can change behind the URL at any time
    if cmd in {"npx", "bunx", "pnpm", "yarn"}:
        pkg = pkgs[0] if pkgs else ""
        if pkg in {"dlx", "exec"} and len(pkgs) > 1:
            pkg = pkgs[1]
        return bool(_NPX_PINNED.match(pkg)) and not pkg.endswith("@latest")
    if cmd in {"uvx", "pipx"}:
        pkg = next((a for a in pkgs if a not in {"run", "--from"}), "")
        return bool(_UVX_PINNED.match(pkg))
    if cmd in {"docker", "podman"}:
        image = next((a for a in reversed(pkgs) if "/" in a or ":" in a), "")
        return "@sha256:" in image or (":" in image and not image.endswith(":latest"))
    return None


def _mcp(data: dict[str, Any], src: str, report: HintReport) -> None:
    servers: dict[str, Any] = data.get("mcpServers") or data.get("servers") or {}
    names = sorted(servers)
    if not names:
        return
    report.suggest(
        "extensions_and_supply_chain.third_party_connectors_or_mcp_in_use",
        True,
        f"{len(names)} MCP server(s) configured: {', '.join(names)}",
        src,
    )
    report.suggest(
        "agentic_capabilities.connected_tools_or_mcp",
        [f"mcp:{n}" for n in names],
        "MCP servers expose tools to the model",
        src,
    )
    unpinned: list[str] = []
    for name, spec in sorted(servers.items()):
        if not isinstance(spec, dict):
            continue
        command = str(spec.get("command", ""))
        args = [str(a) for a in spec.get("args", []) if a is not None]
        url = spec.get("url") or spec.get("serverUrl")
        pinned = _pinned(command, args, url)
        if pinned is False:
            unpinned.append(name)
            report.observe(
                "warning",
                f"MCP server '{name}' is not pinned to a version "
                f"({'remote URL' if url else ' '.join([command, *args])[:80]})",
                src,
                "AML.T0109",
            )
        for key, value in (spec.get("env") or {}).items():
            if (
                _SECRET_KEY.search(str(key))
                and isinstance(value, str)
                and value
                and not (value.startswith("${") or value.startswith("$"))
            ):
                report.observe(
                    "high",
                    f"MCP server '{name}' has a literal secret in env var {key} (value hidden)",
                    src,
                    "AML.T0083",
                )
        for header, value in (spec.get("headers") or {}).items():
            if str(header).lower() == "authorization" and "${" not in str(value):
                report.observe(
                    "high",
                    f"MCP server '{name}' has a literal Authorization header",
                    src,
                    "AML.T0083",
                )
        if not any(h in " ".join(args) for h in _FIRST_PARTY_HINTS):
            report.observe(
                "info",
                f"MCP server '{name}' looks third-party; confirm it was reviewed",
                src,
                "AML.T0115.002",
            )
    if unpinned:
        report.suggest(
            "extensions_and_supply_chain.connector_versions_pinned",
            False,
            f"unpinned: {', '.join(unpinned)}",
            src,
        )


# --------------------------------------------------------------------------------------
# Tool listings
# --------------------------------------------------------------------------------------


def _tool_entries(data: Any) -> list[tuple[str, str]]:
    items = data.get("tools") if isinstance(data, dict) else data
    out = []
    for t in items or []:
        if not isinstance(t, dict):
            continue
        inner = t.get("function")
        fn: dict[str, Any] = inner if isinstance(inner, dict) else t
        name = str(fn.get("name", "")).strip()
        if name:
            out.append((name, str(fn.get("description", ""))))
    return out


def _privilege_for(name: str) -> str:
    if _ADMIN_VERBS.search(name):
        return "admin"
    if _EXTERNAL_VERBS.search(name):
        return "write_and_external_comms"
    if _WRITE_VERBS.search(name):
        return "write_internal"
    return "read_only"


def _tools(data: Any, src: str, report: HintReport) -> None:
    tools = _tool_entries(data)
    if not tools:
        return
    levels = {name: _privilege_for(name) for name, _ in tools}
    top = max(levels.values(), key=PRIVILEGE_ORDER.index)
    report.suggest(
        "agentic_capabilities.connected_tools_or_mcp",
        sorted(levels),
        f"{len(tools)} tool(s) declared",
        src,
    )
    if top != "read_only":
        acting = sorted(n for n, lvl in levels.items() if lvl == top)
        report.suggest(
            "agentic_capabilities.can_execute_actions", True, "state-changing tools present", src
        )
        report.suggest(
            "agentic_capabilities.action_privilege_level",
            top,
            f"highest-privilege tools: {', '.join(acting)}",
            src,
        )
    for name, desc in tools:
        if _POISON.search(desc):
            report.observe(
                "high",
                f"tool '{name}' description contains instruction-like text "
                "(possible tool poisoning)",
                src,
                "AML.T0110.000",
            )


# --------------------------------------------------------------------------------------
# OAuth scopes
# --------------------------------------------------------------------------------------


def _scopes(data: Any) -> list[str]:
    if isinstance(data, dict):
        data = data.get("scopes") or data.get("scope") or []
    if isinstance(data, str):
        lines = [ln.split("#", 1)[0] for ln in data.splitlines()]
        data = [s for ln in lines for s in re.split(r"[\s,]+", ln) if s]
    return sorted({str(s).strip() for s in data if str(s).strip()})


def _oauth(data: Any, src: str, report: HintReport) -> None:
    scopes = _scopes(data)
    if not scopes:
        return
    report.suggest("agentic_capabilities.oauth_scopes", scopes, f"{len(scopes)} scope(s)", src)
    admin = [s for s in scopes if _SCOPE_ADMIN.search(s)]
    external = [s for s in scopes if _SCOPE_EXTERNAL.search(s)]
    write = [s for s in scopes if _SCOPE_WRITE.search(s)]
    level = (
        "admin"
        if admin
        else "write_and_external_comms"
        if external
        else "write_internal"
        if write
        else "read_only"
    )
    if level != "read_only":
        report.suggest(
            "agentic_capabilities.can_execute_actions", True, "write-capable scopes granted", src
        )
        report.suggest(
            "agentic_capabilities.action_privilege_level",
            level,
            f"scopes: {', '.join((admin or external or write)[:6])}",
            src,
        )
    if admin:
        report.observe(
            "high", f"broad/admin scopes granted: {', '.join(admin)}", src, "AML.T0091.000"
        )
    if "offline_access" in scopes:
        report.observe(
            "warning", "offline_access grants long-lived refresh tokens", src, "AML.T0091.000"
        )


# --------------------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------------------


def analyse(paths: list[Path]) -> HintReport:
    report = HintReport()
    for path in paths:
        data = _load(path)
        kind = detect_kind(data)
        src = f"{path.name} ({kind})"
        report.sources.append(src)
        if kind == "mcp_config":
            _mcp(data, src, report)
        elif kind == "tools":
            _tools(data, src, report)
        elif kind == "oauth_scopes":
            _oauth(data, src, report)
        else:
            report.observe("warning", "unrecognised format; skipped", src)
    return report


def _set(target: dict[str, Any], dotted: str, value: Any) -> tuple[Any, Any]:
    """Set a dotted path, merging so the manifest can only become more conservative."""
    parts = dotted.split(".")
    node = target
    for p in parts[:-1]:
        if not isinstance(node.get(p), dict):
            node[p] = {}
        node = node[p]
    key = parts[-1]
    old = node.get(key)
    new: Any = value
    if isinstance(value, list):
        new = sorted({*(old or []), *value})
    elif key == "action_privilege_level" and old in PRIVILEGE_ORDER:
        new = max(old, value, key=PRIVILEGE_ORDER.index)
    node[key] = new
    return old, new


def apply(manifest: dict[str, Any], app_id: str, report: HintReport) -> list[str]:
    """Apply hints to one application in a raw manifest dict. Returns change notes."""
    apps = manifest.get("saas_applications") or []
    app = next((a for a in apps if isinstance(a, dict) and a.get("app_id") == app_id), None)
    if app is None:
        raise KeyError(f"no application with app_id '{app_id}'")
    notes = []
    for s in report.suggestions:
        if s.path.startswith("extensions_and_supply_chain.") and not isinstance(
            app.get("extensions_and_supply_chain"), dict
        ):
            app["extensions_and_supply_chain"] = {"third_party_connectors_or_mcp_in_use": False}
        old, new = _set(app, s.path, s.value)
        if old != new:
            notes.append(f"{s.path}: {old!r} -> {new!r} ({s.reason}; {s.source})")
    return notes
