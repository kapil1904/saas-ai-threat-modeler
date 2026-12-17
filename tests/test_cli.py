from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from saas_ai_tm.cli import app

from .conftest import EXAMPLES, MINI_ATLAS_V6

runner = CliRunner()


def test_version() -> None:
    r = runner.invoke(app, ["--version"])
    assert r.exit_code == 0 and "saas-ai-tm" in r.output


def test_init_then_validate(tmp_path: Path) -> None:
    out = tmp_path / "stack.yaml"
    assert runner.invoke(app, ["init", "--output", str(out)]).exit_code == 0
    assert runner.invoke(app, ["init", "--output", str(out)]).exit_code == 1  # no clobber
    assert runner.invoke(app, ["init", "--output", str(out), "--force"]).exit_code == 0
    r = runner.invoke(app, ["validate", str(out)])
    assert r.exit_code == 0, r.output
    assert "is valid" in r.output


def test_validate_failure_and_strict() -> None:
    r = runner.invoke(app, ["validate", str(EXAMPLES / "invalid" / "typos_and_bad_values.yaml")])
    assert r.exit_code == 1
    r = runner.invoke(app, ["validate", str(EXAMPLES / "multi_saas_enterprise.yaml")])
    assert r.exit_code == 0 and "omitted" in r.output
    r = runner.invoke(app, ["validate", "--strict", str(EXAMPLES / "multi_saas_enterprise.yaml")])
    assert r.exit_code == 2


def test_validate_knowledge_ok_and_broken(knowledge_copy: Path) -> None:
    assert runner.invoke(app, ["validate-knowledge"]).exit_code == 0
    (knowledge_copy / "atlas_v6_cache.yaml").unlink()
    r = runner.invoke(app, ["validate-knowledge", "--knowledge", str(knowledge_copy)])
    assert r.exit_code == 1


def test_schema_check_and_write(tmp_path: Path) -> None:
    assert runner.invoke(app, ["schema", "--check"]).exit_code == 0
    target = tmp_path / "s.json"
    assert runner.invoke(app, ["schema", "-o", str(target), "--check"]).exit_code == 1
    assert runner.invoke(app, ["schema", "-o", str(target)]).exit_code == 0
    assert runner.invoke(app, ["schema", "-o", str(target), "--check"]).exit_code == 0


def test_sync_atlas_from_file(tmp_path: Path) -> None:
    src = tmp_path / "atlas.yaml"
    src.write_text(MINI_ATLAS_V6)
    cache = tmp_path / "cache.yaml"
    r = runner.invoke(app, ["sync-atlas", "--from-file", str(src), "--cache", str(cache)])
    assert r.exit_code == 0, r.output
    assert "2099.01" in r.output and cache.exists()
    bad = tmp_path / "bad.yaml"
    bad.write_text("format-version: 4.0.0\n")
    r = runner.invoke(app, ["sync-atlas", "--from-file", str(bad), "--cache", str(cache)])
    assert r.exit_code == 1


def test_atlas_info() -> None:
    r = runner.invoke(app, ["atlas-info"])
    assert r.exit_code == 0 and "techniques" in r.output
    r = runner.invoke(app, ["atlas-info", "AML.T0077"])
    assert r.exit_code == 0 and "LLM Response Rendering" in r.output
    assert runner.invoke(app, ["atlas-info", "AML.T9999"]).exit_code == 1


def test_assess_writes_json_and_gates(tmp_path: Path) -> None:
    import json

    out = tmp_path / "r"
    r = runner.invoke(app, ["assess", str(EXAMPLES / "local_chatbot_testbed.yaml"), "-o", str(out)])
    assert r.exit_code == 0, r.output
    data = json.loads((out / "assessment.json").read_text())
    assert data["tier_counts"]["critical"] >= 1
    r = runner.invoke(
        app,
        [
            "assess",
            str(EXAMPLES / "local_chatbot_testbed.yaml"),
            "-o",
            str(out),
            "--fail-on",
            "high",
        ],
    )
    assert r.exit_code == 3
    r = runner.invoke(
        app,
        [
            "assess",
            str(EXAMPLES / "local_chatbot_testbed_hardened.yaml"),
            "-o",
            str(out),
            "--fail-on",
            "medium",
        ],
    )
    assert r.exit_code == 0
    assert (
        runner.invoke(
            app,
            [
                "assess",
                str(EXAMPLES / "local_chatbot_testbed.yaml"),
                "-o",
                str(out),
                "--fail-on",
                "severe",
            ],
        ).exit_code
        == 1
    )
    r = runner.invoke(
        app,
        [
            "assess",
            str(EXAMPLES / "multi_saas_enterprise.yaml"),
            "-o",
            str(out),
            "--app",
            "crm-ai-01",
        ],
    )
    assert r.exit_code == 0 and "itsm" not in r.output
    assert (
        runner.invoke(
            app, ["assess", str(EXAMPLES / "multi_saas_enterprise.yaml"), "--app", "nope"]
        ).exit_code
        == 1
    )
    assert (
        runner.invoke(
            app, ["assess", str(EXAMPLES / "invalid" / "typos_and_bad_values.yaml")]
        ).exit_code
        == 1
    )
