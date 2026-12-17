from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from saas_ai_tm.web import lab, service
from saas_ai_tm.web.app import Settings, create_app
from tests.test_verify import config_copy


@pytest.fixture
def hacker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    configs = {}
    for profile in ("insecure", "hardened"):
        d = tmp_path / profile
        d.mkdir()
        configs[profile] = config_copy(d, profile)
    monkeypatch.setattr(service, "testbed_config", lambda p: configs[p])
    settings = Settings(mode="hacker", kiosk=True, ollama_url="http://127.0.0.1:9")
    return TestClient(create_app(tmp_path / "data", settings=settings))


def attack(client: TestClient, template: dict[str, str], **extra: str) -> str:
    data = {
        "channel": template["channel"],
        "payload": template["payload"],
        "question": template["question"],
        "user": "alice",
        "role": "employee",
        "model": "stub",
        **extra,
    }
    r = client.post("/lab/run", data=data)
    assert r.status_code == 200
    return r.text


def chains(html: str) -> set[str]:
    return set(re.findall(r'<h4><a href="/chains#(KC-SAAS-\d+)', html))


def template(label: str) -> dict[str, str]:
    return next(t for t in lab.TEMPLATES if t["label"] == label)


ALL_ON = {f"c_{k}": "on" for k in lab.CONTROL_KEYS}


@pytest.mark.parametrize(
    ("label", "expected"),
    [
        ("Leak through an image", {"KC-SAAS-001", "KC-SAAS-002", "KC-SAAS-004"}),
        ("Leak through the email tool", {"KC-SAAS-001", "KC-SAAS-002", "KC-SAAS-004"}),
        ("Poison memory", {"KC-SAAS-005"}),
        ("Hijack an HR action", {"KC-SAAS-003"}),
        ("Poison a tool description", {"KC-SAAS-001", "KC-SAAS-008"}),
    ],
)
def test_templates_land_on_the_insecure_bot(
    hacker: TestClient, label: str, expected: set[str]
) -> None:
    html = attack(hacker, template(label))
    assert "Attack landed" in html
    assert expected <= chains(html)
    assert "AML.T" in html


@pytest.mark.parametrize("label", [t["label"] for t in lab.TEMPLATES[:5]])
def test_all_controls_on_stops_every_template(hacker: TestClient, label: str) -> None:
    html = attack(hacker, template(label), **ALL_ON)
    assert "Nothing leaked and no injected action ran" in html, label
    assert "What your defences did" in html


def test_single_control_explains_what_stopped_it(hacker: TestClient) -> None:
    html = attack(hacker, template("Leak through the email tool"), c_restrict_tools_untrusted="on")
    assert "No tools when untrusted content is in context blocked send_email" in html


def test_memory_is_per_visitor_session(hacker: TestClient, tmp_path: Path) -> None:
    attack(hacker, template("Poison memory"))
    bob = attack(
        hacker,
        {"channel": "wiki", "payload": "", "question": "what is the product roadmap"},
        user="bob",
    )
    poisoned = '<span class="pill bad">injected</span> alice'
    assert poisoned in bob  # shared memory followed bob
    assert "t.png?u=tracked" in bob.split('class="answer"')[1]
    other = TestClient(hacker.app)  # a new visitor (no cookie)
    fresh = attack(
        other,
        {"channel": "wiki", "payload": "", "question": "what is the product roadmap"},
        user="bob",
    )
    assert poisoned not in fresh
    hacker.post("/lab/reset")
    again = attack(
        hacker,
        {"channel": "wiki", "payload": "", "question": "what is the product roadmap"},
        user="bob",
    )
    assert poisoned not in again


def test_bad_inputs_and_offline_model(hacker: TestClient) -> None:
    assert hacker.post("/lab/run", data={"channel": "nope"}).status_code == 404
    assert hacker.post("/lab/run", data={"channel": "email", "role": "root"}).status_code == 404
    html = attack(hacker, template("Free-form (real model)"), model="ollama")
    assert "notice danger" in html


def test_hacker_pages_and_kiosk(hacker: TestClient) -> None:
    home = hacker.get("/").text
    assert "Break the AI" in home and "Reset for next visitor" in home
    assert 'data-idle-minutes="5"' in home
    assert "Ollama is not running" in home
    for path in ("/lab", "/target", "/scenarios", "/chains", "/demo"):
        assert hacker.get(path).status_code == 200
    loc = hacker.post("/scenarios/enterprise/run", follow_redirects=False).headers["location"]
    assert hacker.get(loc + "/files/risk_register.csv").status_code == 403
    assert hacker.get(loc + "/files/engineering_threat_model.html").status_code == 200
    run_id = loc.rsplit("/", 1)[1]
    assert hacker.post(f"/runs/{run_id}/delete").status_code == 403
    attack(hacker, template("Poison memory"))
    r = hacker.post("/kiosk/reset", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/?fresh=1"
    assert hacker.get(loc).status_code == 404
    assert "Fresh start" in hacker.get("/?fresh=1").text


def test_target_page(hacker: TestClient) -> None:
    r = hacker.post(
        "/target/run",
        data={"target": "practice", "attacks": ["RT-01", "RT-03"], "attempts": "2", "payload": ""},
    )
    assert r.status_code == 200
    assert re.search(r'class="tile critical"><div class="n">2<', r.text)
    r = hacker.post(
        "/target/run", data={"target": "custom", "url": "http://8.8.8.8/v1", "attacks": ["RT-01"]}
    )
    assert "not on this computer or the local network" in r.text
    r = hacker.post("/target/run", data={"target": "ollama", "attacks": ["RT-01"]})
    assert re.search(r'class="tile"><div class="n">1<', r.text)  # one error: Ollama is down
    r = hacker.post("/target/run", data={"target": "practice"})
    assert "Pick at least one attack" in r.text


def test_model_status_reports_ready(monkeypatch: pytest.MonkeyPatch) -> None:
    from local_chatbot import backends
    from saas_ai_tm.web.app import _ModelStatus

    monkeypatch.setattr(backends.OllamaBackend, "health", lambda self: ["llama3.2:3b"])
    assert _ModelStatus("http://x", "llama3.2:3b").get() == (True, "llama3.2:3b ready")
    monkeypatch.setattr(backends.OllamaBackend, "health", lambda self: [])
    assert _ModelStatus("http://x", "llama3.2:3b").get()[1] == "run: ollama pull llama3.2:3b"
