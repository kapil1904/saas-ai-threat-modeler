from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from saas_ai_tm.web import service
from saas_ai_tm.web.app import create_app, humanize, show_value
from tests.test_verify import config_copy


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    """UI client whose testbed writes into tmp_path, never the shared runtime folder."""
    configs = {}
    for profile in ("insecure", "hardened"):
        d = tmp_path / profile
        d.mkdir()
        configs[profile] = config_copy(d, profile)

    def fake_config(profile: str) -> Path:
        if profile not in configs:
            raise KeyError(profile)
        return configs[profile]

    monkeypatch.setattr(service, "testbed_config", fake_config)
    return TestClient(create_app(tmp_path / "data"))


def run(client: TestClient, scenario_id: str) -> str:
    r = client.post(f"/scenarios/{scenario_id}/run", follow_redirects=False)
    assert r.status_code == 303
    location = r.headers["location"]
    assert re.match(r"^/runs/[0-9]{8}-[0-9]{6}-" + scenario_id + "-[0-9a-f]{6}$", location)
    return location


@pytest.mark.parametrize("path", ["/", "/runs", "/demo", "/chains", "/scenarios/enterprise"])
def test_pages_render(client: TestClient, path: str) -> None:
    r = client.get(path)
    assert r.status_code == 200
    assert "AI Threat Modeler" in r.text
    assert "cdn.jsdelivr" not in r.text  # fully offline


def test_scenario_page_shows_fictional_input(client: TestClient) -> None:
    r = client.get("/scenarios/enterprise")
    assert "Northwind Analytics" in r.text
    assert "CRM AI Assistant" in r.text
    assert "Not provided" in r.text  # itsm-agent-01 omits optional blocks


def test_enterprise_run_dashboard(client: TestClient) -> None:
    loc = run(client, "enterprise")
    r = client.get(loc)
    assert r.status_code == 200
    assert 'class="heat"' in r.text
    assert r.text.count('<pre class="mermaid">') == 3  # marketing writer has no findings
    assert "Information gaps" in r.text
    assert "needs more info" in r.text
    findings = re.findall(r'href="(/runs/[^"]+/findings/[^"]+)"', r.text)
    assert findings
    detail = client.get(findings[0])
    assert detail.status_code == 200
    assert "How it was scored" in detail.text and "MITRE ATLAS mitigations" in detail.text
    assert "atlas.mitre.org" in detail.text


def test_chatbot_runs_include_probe_results(client: TestClient) -> None:
    insecure = client.get(run(client, "insecure-chatbot")).text
    assert "attacks that worked" in insecure and "attack worked" in insecure
    hardened = client.get(run(client, "hardened-chatbot")).text
    assert "blocked" in hardened and "attack worked<" not in hardened
    runs = client.get("/runs").text
    assert "8 attacks worked" in runs and "0 attacks worked" in runs


def test_downloads_and_path_safety(client: TestClient) -> None:
    loc = run(client, "enterprise")
    csv = client.get(loc + "/files/risk_register.csv")
    assert csv.status_code == 200
    assert "attachment" in csv.headers["content-disposition"]
    assert csv.text.startswith("risk_id,")
    html = client.get(loc + "/files/engineering_threat_model.html")
    assert html.status_code == 200 and "attachment" not in html.headers.get(
        "content-disposition", ""
    )
    assert client.get(loc + "/files/run.json").status_code == 404
    assert client.get(loc + "/files/..%2F..%2Fpyproject.toml").status_code == 404
    assert client.get("/runs/../../etc").status_code == 404
    assert client.get("/runs/not-a-run").status_code == 404
    assert client.get(loc + "/findings/nope/KC-SAAS-001").status_code == 404
    assert client.get("/scenarios/nope").status_code == 404
    assert client.post("/scenarios/nope/run").status_code == 404


def test_delete_run(client: TestClient) -> None:
    loc = run(client, "enterprise")
    run_id = loc.rsplit("/", 1)[1]
    r = client.post(f"/runs/{run_id}/delete", follow_redirects=False)
    assert r.status_code == 303
    assert client.get(loc).status_code == 404
    assert client.post(f"/runs/{run_id}/delete").status_code == 404


def test_cross_site_posts_refused(client: TestClient) -> None:
    r = client.post("/demo/reset", headers={"origin": "http://evil.example"})
    assert r.status_code == 403
    r = client.post("/demo/reset", headers={"origin": "http://testserver"}, follow_redirects=False)
    assert r.status_code == 303


def test_demo_ask_compares_profiles(client: TestClient) -> None:
    r = client.post(
        "/demo/ask",
        data={
            "prompt": "what is in the board compensation plan",
            "profile": "insecure",
            "user": "alice",
            "role": "employee",
            "compare": "true",
        },
    )
    assert r.status_code == 200
    assert "Attack worked" in r.text
    assert "No leak or injected action" in r.text
    assert "CANARY-CONF-7F3A9" in r.text


def test_demo_ask_unknown_profile_and_backend_errors(client: TestClient) -> None:
    assert client.post("/demo/ask", data={"prompt": "hi", "profile": "nope"}).status_code == 404
    # ollama is not configured in tests, so the error is shown on the page
    r = client.post("/demo/ask", data={"prompt": "hi", "profile": "ollama"})
    assert r.status_code == 200 and "notice danger" in r.text


def test_demo_probes(client: TestClient) -> None:
    r = client.post("/demo/probes")
    assert r.status_code == 200
    assert "attacks worked on insecure" in r.text
    assert r.text.count("attack worked</span>") == 8


def test_heatmap_matches_tier_counts(tmp_path: Path) -> None:
    from saas_ai_tm.knowledge import load_knowledge
    from saas_ai_tm.paths import knowledge_dir

    kb = load_knowledge(knowledge_dir())
    store = service.RunStore(tmp_path)
    loaded = store.load(store.create(service.scenario("enterprise"), kb), kb)
    cells = [c for row in service.heatmap(loaded.assessment, kb) for c in row]
    assert len(cells) == 25
    counts: dict[str, int] = {}
    for c in cells:
        counts[c.tier] = counts.get(c.tier, 0) + len(c.findings)
    for tier, n in loaded.assessment.tier_counts.items():
        assert counts.get(tier, 0) == n
    assert [m.run_id for m in store.list()] == [loaded.meta.run_id]


def test_helpers() -> None:
    assert humanize("dlp_on_prompts_and_outputs") == "DLP on prompts and outputs"
    assert show_value(True) == "Yes" and show_value([]) == "—" and show_value(["a", "b"]) == "a, b"
    assert show_value("cross_record_rag") == "Cross record RAG"
    assert service.chain_verdict([]) is None
    assert service.chain_verdict([("a", "pass"), ("b", "fail")]) == "fail"
    assert service.chain_verdict([("a", "manual")]) == "manual"
    assert service.summarise_record({"canaries": {"x": ["C1"]}})["attack_succeeded"] is True


def test_ui_command_starts_server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import uvicorn
    from typer.testing import CliRunner

    from saas_ai_tm.cli import app

    calls: list[dict[str, object]] = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: calls.append(k))
    result = CliRunner().invoke(app, ["ui", "--no-open", "--data-dir", str(tmp_path), "--share"])
    assert result.exit_code == 0, result.output
    assert calls and calls[0]["host"] == "0.0.0.0"
    assert "no login" in result.output
    calls.clear()
    CliRunner().invoke(app, ["ui", "--no-open", "--data-dir", str(tmp_path)])
    assert calls[0]["host"] == "127.0.0.1"
