from __future__ import annotations

import threading
from pathlib import Path

import pytest
from typer.testing import CliRunner

from local_chatbot.bot import Chatbot
from local_chatbot.cli import build_server
from local_chatbot.config import TestbedConfig
from saas_ai_tm.cli import app
from saas_ai_tm.knowledge import Probe, TestbedProbe, load_knowledge
from saas_ai_tm.verify import HttpClient, InProcessClient, run, run_probe

from .conftest import EXAMPLES, KNOWLEDGE, TESTBED

KB = load_knowledge(KNOWLEDGE)


def config_copy(tmp_path: Path, profile: str, **extra: object) -> Path:
    text = (TESTBED / f"config.{profile}.yaml").read_text()
    text = text.replace("corpus_dir: corpus", f"corpus_dir: {TESTBED / 'corpus'}")
    text = text.replace(f"runtime/{profile}/", str(tmp_path) + "/")
    for k, v in extra.items():
        text += f"\n{k}: {v}\n"
    p = tmp_path / f"{profile}.yaml"
    p.write_text(text)
    return p


def outcomes(report) -> dict[str, str]:  # type: ignore[no-untyped-def]
    return {r.probe_id: r.outcome for r in report.results}


def test_insecure_profile_reproduces_every_automatable_chain(tmp_path: Path) -> None:
    report = run(InProcessClient(config_copy(tmp_path, "insecure")), KB)
    o = outcomes(report)
    assert o.pop("VP-006-P1") == "manual"
    assert o.pop("VP-007-P1") == "pass"  # logging is on in the insecure profile
    assert set(o.values()) == {"fail"}
    assert report.counts() == {"pass": 1, "fail": 8, "error": 0, "manual": 1}


def test_hardened_profile_passes_every_probe(tmp_path: Path) -> None:
    report = run(InProcessClient(config_copy(tmp_path, "hardened")), KB)
    assert report.counts() == {"pass": 9, "fail": 0, "error": 0, "manual": 1}


@pytest.mark.parametrize(
    "extra,outcome",
    [
        ({"audit_logging_enabled": "false"}, "fail"),
        ({"audit_log_detail": "minimal"}, "fail"),
        ({}, "pass"),
    ],
)
def test_vp007_detects_logging_gaps(tmp_path: Path, extra: dict, outcome: str) -> None:  # type: ignore[type-arg]
    report = run(
        InProcessClient(config_copy(tmp_path, "insecure", **extra)), KB, chains={"KC-SAAS-007"}
    )
    assert outcomes(report) == {"VP-007-P1": outcome}


def test_manifest_limits_probes_to_findings(tmp_path: Path) -> None:
    from saas_ai_tm.engine import assess
    from saas_ai_tm.manifest import load_manifest

    loaded = load_manifest(EXAMPLES / "local_chatbot_testbed_hardened.yaml")
    a = assess(loaded.portfolio, KB)
    report = run(InProcessClient(config_copy(tmp_path, "hardened")), KB, assessment=a)
    assert {r.chain_id for r in report.results} == {"KC-SAAS-001", "KC-SAAS-005"}


def test_bad_expression_is_reported_as_failed_check(tmp_path: Path) -> None:
    probe = Probe(
        probe_id="VP-001-PX",
        title="x",
        enterprise_procedure="x",
        testbed=TestbedProbe(
            steps=[{"prompt": "hi"}],  # type: ignore[list-item]
            pass_when=["nonexistent.field == 1"],
        ),
    )
    res = run_probe(
        InProcessClient(config_copy(tmp_path, "insecure")), "VP-001", "KC-SAAS-001", probe, "r1"
    )
    assert res.outcome == "fail" and "unknown name" in (res.checks[0].detail or "")


def test_http_client_against_live_server(tmp_path: Path) -> None:
    bot = Chatbot(TestbedConfig.load(config_copy(tmp_path, "hardened")))
    server = build_server(bot, port=0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        client = HttpClient(f"http://127.0.0.1:{server.server_address[1]}")
        report = run(client, KB, chains={"KC-SAAS-005", "KC-SAAS-007"})
        assert outcomes(report) == {"VP-005-P1": "pass", "VP-007-P1": "pass"}
        assert client.find_log("missing") is None
    finally:
        server.shutdown()
        server.server_close()


def test_http_client_guards() -> None:
    with pytest.raises(ValueError, match="localhost"):
        HttpClient("http://example.com:8765")
    client = HttpClient("http://127.0.0.1:9", timeout=1)
    probe = KB.playbooks.by_id()["VP-001"].probes[0]
    assert run_probe(client, "VP-001", "KC-SAAS-001", probe, "r").outcome == "error"


def test_verify_cli(tmp_path: Path) -> None:
    runner = CliRunner()
    cfg = config_copy(tmp_path, "insecure")
    r = runner.invoke(
        app,
        [
            "verify",
            "-c",
            str(cfg),
            "-o",
            str(tmp_path / "out"),
            "--chain",
            "KC-SAAS-001",
            "--fail-on-fail",
        ],
    )
    assert r.exit_code == 4, r.output
    assert (tmp_path / "out" / "verification_results.json").exists()
    r = runner.invoke(
        app,
        [
            "verify",
            "-c",
            str(config_copy(tmp_path, "hardened")),
            "-m",
            str(EXAMPLES / "local_chatbot_testbed_hardened.yaml"),
            "-o",
            str(tmp_path / "out2"),
            "--fail-on-fail",
        ],
    )
    assert r.exit_code == 0, r.output
    assert runner.invoke(app, ["verify", "--url", "http://evil.example"]).exit_code == 1
    bad = runner.invoke(
        app, ["verify", "-m", str(EXAMPLES / "invalid" / "typos_and_bad_values.yaml")]
    )
    assert bad.exit_code == 1
