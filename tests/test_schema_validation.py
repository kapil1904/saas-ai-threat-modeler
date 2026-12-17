from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest
import yaml
from pydantic import ValidationError

from saas_ai_tm.knowledge import load_knowledge
from saas_ai_tm.manifest import ManifestError, load_manifest
from saas_ai_tm.models import CompensatingControls, Portfolio, portfolio_json_schema

from .conftest import EXAMPLES, KNOWLEDGE, ROOT

VALID = sorted(EXAMPLES.glob("*.yaml"))


@pytest.mark.parametrize("path", VALID, ids=lambda p: p.name)
def test_examples_are_valid(path: Path) -> None:
    loaded = load_manifest(path, load_knowledge(KNOWLEDGE).sensitivity)
    assert loaded.portfolio.saas_applications


def test_starter_template_is_valid(tmp_path: Path) -> None:
    from importlib import resources

    text = resources.files("saas_ai_tm").joinpath("templates/starter_manifest.yaml").read_text()
    p = tmp_path / "m.yaml"
    p.write_text(text)
    loaded = load_manifest(p)
    assert loaded.warnings == []


def test_invalid_example_reports_every_problem() -> None:
    with pytest.raises(ManifestError) as exc:
        load_manifest(EXAMPLES / "invalid" / "typos_and_bad_values.yaml")
    details = "\n".join(exc.value.details)
    assert "risk_appetite" in details
    assert "app_id must be" in details
    assert "did you mean 'connected_sources'" in details
    assert "accepts_external_content" in details
    assert "read_only' when can_execute_actions is false" in details
    assert "siem_audit_log_integration: Field required" in details


def test_generated_schema_file_is_current() -> None:
    on_disk = json.loads((ROOT / "schemas" / "saas_portfolio.schema.json").read_text())
    assert on_disk == json.loads(json.dumps(portfolio_json_schema()))


@pytest.mark.parametrize("path", VALID, ids=lambda p: p.name)
def test_json_schema_agrees_with_pydantic(path: Path) -> None:
    schema = portfolio_json_schema()
    jsonschema.Draft202012Validator.check_schema(schema)
    jsonschema.validate(yaml.safe_load(path.read_text()), schema)


def test_json_schema_rejects_unknown_keys() -> None:
    data = yaml.safe_load((EXAMPLES / "local_chatbot_testbed.yaml").read_text())
    data["saas_applications"][0]["grounding"]["typo"] = True
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(data, portfolio_json_schema())


def _base() -> dict:
    return yaml.safe_load((EXAMPLES / "local_chatbot_testbed.yaml").read_text())


def test_iso_42001_is_rejected_with_explanation() -> None:
    data = _base()
    data["organization"]["target_frameworks"] = ["MITRE_ATLAS", "ISO_42001"]
    with pytest.raises(ValidationError, match=r"out of scope for v0\.1"):
        Portfolio.model_validate(data)


def test_duplicate_app_ids_rejected() -> None:
    data = _base()
    data["saas_applications"].append(data["saas_applications"][0])
    with pytest.raises(ValidationError, match="duplicate app_id"):
        Portfolio.model_validate(data)


def test_control_evidence_keys_must_be_controls() -> None:
    with pytest.raises(ValidationError, match="unknown control keys"):
        CompensatingControls(control_evidence={"not_a_control": "x"})


def test_enabled_controls_listing() -> None:
    c = CompensatingControls(memory_hardening=True, generative_ai_guardrails=True)
    assert c.enabled() == ["generative_ai_guardrails", "memory_hardening"]


def test_json_manifest_and_warnings(tmp_path: Path) -> None:
    data = _base()
    app = data["saas_applications"][0]
    app["data_classification"] = ["internal", "mystery_label", "internal"]
    del app["memory_and_persistence"]
    app["agentic_capabilities"]["connected_tools_or_mcp"] = []
    app["untrusted_inputs"]["channels"] = []
    p = tmp_path / "m.json"
    p.write_text(json.dumps(data))
    loaded = load_manifest(p, load_knowledge(KNOWLEDGE).sensitivity)
    app_model = loaded.portfolio.saas_applications[0]
    assert app_model.data_classification == ["internal", "mystery_label"]
    w = "\n".join(loaded.warnings)
    assert "mystery_label" in w
    assert "memory_and_persistence' omitted" in w
    assert "no connected_tools_or_mcp" in w
    assert "no channels listed" in w


@pytest.mark.parametrize(
    "content,match",
    [("- just\n- a list\n", "top level must be a mapping"), ("a: [unclosed\n", "could not parse")],
)
def test_unparseable_manifests(tmp_path: Path, content: str, match: str) -> None:
    p = tmp_path / "bad.yaml"
    p.write_text(content)
    with pytest.raises(ManifestError, match=match):
        load_manifest(p)


def test_missing_manifest(tmp_path: Path) -> None:
    with pytest.raises(ManifestError, match="not found"):
        load_manifest(tmp_path / "nope.yaml")
