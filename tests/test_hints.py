from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from saas_ai_tm import hints
from saas_ai_tm.cli import app

from .conftest import EXAMPLES

H = EXAMPLES / "hints"


def by_path(report: hints.HintReport) -> dict[str, list[object]]:
    out: dict[str, list[object]] = {}
    for s in report.suggestions:
        out.setdefault(s.path, []).append(s.value)
    return out


def test_mcp_config_analysis() -> None:
    r = hints.analyse([H / "claude_desktop_config.json"])
    s = by_path(r)
    assert s["extensions_and_supply_chain.third_party_connectors_or_mcp_in_use"] == [True]
    assert s["extensions_and_supply_chain.connector_versions_pinned"] == [False]
    msgs = [(o.severity, o.message, o.atlas_technique) for o in r.observations]
    assert any(sev == "high" and "CRM_API_KEY" in m and t == "AML.T0083" for sev, m, t in msgs)
    assert not any("sk-test" in m for _, m, _ in msgs)  # secret values never echoed
    assert any("community-weather" in m and "not pinned" in m for _, m, _ in msgs)
    assert not any("'filesystem' is not pinned" in m for _, m, _ in msgs)
    assert not any("remote-tickets' has a literal" in m for _, m, _ in msgs)  # ${VAR} is fine


@pytest.mark.parametrize(
    "command,args,url,expected",
    [
        ("npx", ["-y", "pkg@1.2.3"], None, True),
        ("npx", ["-y", "@scope/pkg@1.0.0"], None, True),
        ("npx", ["-y", "pkg@latest"], None, False),
        ("npx", ["-y", "pkg"], None, False),
        ("pnpm", ["dlx", "pkg@2.0.0"], None, True),
        ("uvx", ["pkg==1.0"], None, True),
        ("uvx", ["pkg"], None, False),
        ("docker", ["run", "-i", "ghcr.io/x/y:1.2"], None, True),
        ("docker", ["run", "-i", "ghcr.io/x/y:latest"], None, False),
        ("docker", ["run", "ghcr.io/x/y@sha256:abc"], None, True),
        ("", [], "https://x.invalid/sse", False),
        ("/usr/local/bin/custom-server", [], None, None),
    ],
)
def test_pinning_rules(
    command: str, args: list[str], url: str | None, expected: bool | None
) -> None:
    assert hints._pinned(command, args, url) is expected


def test_tool_listing_analysis() -> None:
    r = hints.analyse([H / "tools_list.json"])
    s = by_path(r)
    assert s["agentic_capabilities.action_privilege_level"] == ["write_and_external_comms"]
    assert any(
        o.atlas_technique == "AML.T0110.000" and "get_forecast" in o.message for o in r.observations
    )


def test_openai_style_and_plain_tool_lists(tmp_path: Path) -> None:
    p = tmp_path / "t.json"
    p.write_text(
        json.dumps([{"type": "function", "function": {"name": "delete_user", "description": "x"}}])
    )
    assert by_path(hints.analyse([p]))["agentic_capabilities.action_privilege_level"] == ["admin"]
    p.write_text(json.dumps([{"name": "list_items", "description": "read"}]))
    assert "agentic_capabilities.action_privilege_level" not in by_path(hints.analyse([p]))


@pytest.mark.parametrize(
    "scopes,level",
    [
        (["User.Read"], None),
        (["Files.ReadWrite"], "write_internal"),
        (["https://www.googleapis.com/auth/gmail.send"], "write_and_external_comms"),
        (["Directory.ReadWrite.All"], "admin"),
    ],
)
def test_scope_classification(tmp_path: Path, scopes: list[str], level: str | None) -> None:
    p = tmp_path / "s.json"
    p.write_text(json.dumps({"scopes": scopes}))
    got = by_path(hints.analyse([p])).get("agentic_capabilities.action_privilege_level")
    assert got == ([level] if level else None)


def test_text_scopes_and_offline_access() -> None:
    r = hints.analyse([H / "oauth_scopes.txt"])
    assert by_path(r)["agentic_capabilities.action_privilege_level"] == ["admin"]
    assert any("offline_access" in o.message for o in r.observations)


def test_unknown_and_unparseable(tmp_path: Path) -> None:
    p = tmp_path / "x.json"
    p.write_text(json.dumps({"hello": 1}))
    assert hints.analyse([p]).observations[0].message.startswith("unrecognised")
    bad = tmp_path / "bad.json"
    bad.write_text("{nope")
    with pytest.raises(ValueError, match="cannot parse"):
        hints.analyse([bad])
    assert hints.detect_kind([]) == "oauth_scopes"
    assert hints.analyse([_write(tmp_path, "e.json", {"mcpServers": {}})]).suggestions == []


def _write(tmp: Path, name: str, data: object) -> Path:
    p = tmp / name
    p.write_text(json.dumps(data))
    return p


def test_apply_only_makes_manifest_more_conservative() -> None:
    data = yaml.safe_load((EXAMPLES / "multi_saas_enterprise.yaml").read_text())
    r = hints.analyse([H / "tools_list.json"])  # suggests write_and_external_comms
    data["saas_applications"][2]["agentic_capabilities"]["action_privilege_level"] = "admin"
    hints.apply(data, "itsm-agent-01", r)
    assert data["saas_applications"][2]["agentic_capabilities"]["action_privilege_level"] == "admin"
    # Missing extensions block gets created when MCP hints apply.
    notes = hints.apply(data, "itsm-agent-01", hints.analyse([H / "claude_desktop_config.json"]))
    ext = data["saas_applications"][2]["extensions_and_supply_chain"]
    assert ext["third_party_connectors_or_mcp_in_use"] is True and notes
    with pytest.raises(KeyError):
        hints.apply(data, "nope", r)


def test_hints_cli(tmp_path: Path) -> None:
    runner = CliRunner()
    files = [
        str(H / "claude_desktop_config.json"),
        str(H / "tools_list.json"),
        str(H / "oauth_scopes.txt"),
    ]
    r = runner.invoke(app, ["hints", *files])
    assert r.exit_code == 0 and "Suggested manifest values" in r.output
    assert runner.invoke(app, ["hints", *files, "--json"]).exit_code == 0
    out = tmp_path / "m.yaml"
    r = runner.invoke(
        app,
        [
            "hints",
            *files,
            "-m",
            str(EXAMPLES / "multi_saas_enterprise.yaml"),
            "--app",
            "crm-ai-01",
            "-w",
            str(out),
        ],
    )
    assert r.exit_code == 0, r.output
    crm = yaml.safe_load(out.read_text())["saas_applications"][0]
    assert crm["agentic_capabilities"]["action_privilege_level"] == "admin"
    assert runner.invoke(app, ["hints", *files, "-w", str(out)]).exit_code == 1
    assert runner.invoke(app, ["hints", str(tmp_path / "missing.json")]).exit_code == 1
    assert (
        runner.invoke(
            app,
            [
                "hints",
                *files,
                "-m",
                str(EXAMPLES / "multi_saas_enterprise.yaml"),
                "--app",
                "nope",
                "-w",
                str(out),
            ],
        ).exit_code
        == 1
    )
    bad = tmp_path / "bad.json"
    bad.write_text("{")
    assert runner.invoke(app, ["hints", str(bad)]).exit_code == 1
    r = runner.invoke(app, ["hints", *files, "-m", str(EXAMPLES / "multi_saas_enterprise.yaml")])
    assert "--write" in r.output
