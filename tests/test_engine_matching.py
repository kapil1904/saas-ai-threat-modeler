from __future__ import annotations

import copy
from typing import Any

import pytest
import yaml

from saas_ai_tm.engine import EngineError, assess, build_context, evaluate_chain
from saas_ai_tm.knowledge import load_knowledge
from saas_ai_tm.models import Portfolio

from .conftest import EXAMPLES, KNOWLEDGE

KB = load_knowledge(KNOWLEDGE)


def portfolio(name: str) -> Portfolio:
    return Portfolio.model_validate(yaml.safe_load((EXAMPLES / name).read_text()))


def statuses(p: Portfolio, app_id: str | None = None) -> dict[str, str]:
    app = next(a for a in p.saas_applications if app_id in (None, a.app_id))
    return {
        c.chain_id: evaluate_chain(app, p.organization, c, KB).status
        for c in KB.kill_chains.kill_chains
    }


def test_insecure_testbed_matches_expected_chains() -> None:
    s = statuses(portfolio("local_chatbot_testbed.yaml"))
    assert s == {
        "KC-SAAS-001": "triggered",
        "KC-SAAS-002": "triggered",
        "KC-SAAS-003": "triggered",
        "KC-SAAS-004": "triggered",
        "KC-SAAS-005": "triggered",
        "KC-SAAS-006": "not_triggered",
        "KC-SAAS-007": "not_triggered",
        "KC-SAAS-008": "triggered",
    }


def test_hardened_testbed_leaves_only_low_residual_risk() -> None:
    result = assess(portfolio("local_chatbot_testbed_hardened.yaml"), KB)
    assert {f.chain_id for f in result.findings} == {"KC-SAAS-001", "KC-SAAS-005"}
    assert {f.tier for f in result.findings} == {"low"}
    assert result.tier_counts == {"critical": 0, "high": 0, "medium": 0, "low": 2}


def test_marketing_app_has_no_findings() -> None:
    s = statuses(portfolio("multi_saas_enterprise.yaml"), "marketing-writer-01")
    assert set(s.values()) == {"not_triggered"}


def test_omitted_block_makes_chain_indeterminate_and_partial() -> None:
    p = portfolio("multi_saas_enterprise.yaml")
    app = next(a for a in p.saas_applications if a.app_id == "itsm-agent-01")
    f8 = evaluate_chain(app, p.organization, KB.chain("KC-SAAS-008"), KB)
    assert f8.status == "indeterminate"
    assert f8.missing_blocks == ["extensions_and_supply_chain"]
    assert f8.partial_evaluation and "extensions_and_supply_chain" in f8.unknown_facts
    # KC-005: trigger satisfied by background indexing, memory amplifiers assumed present.
    f5 = evaluate_chain(app, p.organization, KB.chain("KC-SAAS-005"), KB)
    assert f5.status == "triggered" and f5.partial_evaluation
    assert any(a.assumed for a in f5.likelihood.amplifiers)


def test_finding_resolves_atlas_and_governance() -> None:
    result = assess(portfolio("local_chatbot_testbed.yaml"), KB)
    f = next(x for x in result.findings if x.chain_id == "KC-SAAS-001")
    assert f.steps[0].technique.name == "LLM Prompt Injection: Indirect"
    assert f.steps[0].tactics == ["Execution"]
    assert f.steps[2].technique.id == "AML.T0077"
    assert {g.id for g in f.governance["owasp_llm"]} >= {"LLM01:2026", "LLM10:2026"}
    assert f.governance["owasp_agentic"][0].title == "Agent Goal Hijack"
    assert f.verification_playbook_id == "VP-001"
    assert f.atlas_mitigations_covered == []  # nothing enabled in the insecure profile
    assert "AML.M0020" in f.atlas_mitigations_missing
    rec = [c.key for c in f.controls_recommended]
    assert rec[0] == "output_link_and_image_sanitization"
    assert "ai_telemetry_monitoring" in rec  # covers missing AML.M0024


def test_controls_cover_atlas_mitigations_and_carry_evidence() -> None:
    result = assess(portfolio("local_chatbot_testbed_hardened.yaml"), KB)
    f = next(x for x in result.findings if x.chain_id == "KC-SAAS-001")
    enabled = {c.key: c for c in f.controls_enabled}
    assert "output_link_and_image_sanitization" in enabled
    assert enabled["output_link_and_image_sanitization"].evidence
    assert "AML.M0020" in f.atlas_mitigations_covered
    step = f.steps[2]
    m20 = next(m for m in step.atlas_mitigations if m.id == "AML.M0020")
    assert "output_link_and_image_sanitization" in m20.covered_by


def test_target_frameworks_filter_governance() -> None:
    data = yaml.safe_load((EXAMPLES / "local_chatbot_testbed.yaml").read_text())
    data["organization"]["target_frameworks"] = ["MITRE_ATLAS", "NIST_AI_RMF"]
    result = assess(Portfolio.model_validate(data), KB)
    assert set(result.findings[0].governance) == {"nist_ai_rmf"}


def test_ranking_order_and_meta() -> None:
    p = portfolio("multi_saas_enterprise.yaml")
    raw = (EXAMPLES / "multi_saas_enterprise.yaml").read_bytes()
    result = assess(p, KB, EXAMPLES / "multi_saas_enterprise.yaml", raw)
    keys = [
        (-KB.scoring.rank(f.tier), -f.impact.score, -f.likelihood.score, -f.likelihood.raw)
        for f in result.findings
    ]
    assert keys == sorted(keys)
    assert result.applications[-1].app_id == "marketing-writer-01"
    assert result.applications[-1].highest_tier is None
    assert result.meta.atlas_release == KB.atlas.source["release"]  # type: ignore[union-attr]
    assert len(result.meta.manifest_sha256) == 64


def test_assessment_is_deterministic() -> None:
    p = portfolio("multi_saas_enterprise.yaml")
    a = assess(p, KB).model_dump_json()
    b = assess(copy.deepcopy(p), KB).model_dump_json()
    assert a == b


def test_derived_facts() -> None:
    p = portfolio("multi_saas_enterprise.yaml")
    ctx: dict[str, Any] = build_context(p.saas_applications[1], KB)  # collab copilot
    assert ctx["derived"] == {
        "max_data_sensitivity": 4,
        "handles_regulated_data": True,
        "untrusted_content_reaches_model": True,
    }
    unknown_label = p.saas_applications[3].model_copy(update={"data_classification": ["zzz"]})
    assert build_context(unknown_label, KB)["derived"]["max_data_sensitivity"] == 3


def test_engine_requires_atlas(knowledge_copy) -> None:  # type: ignore[no-untyped-def]
    (knowledge_copy / "atlas_v6_cache.yaml").unlink()
    kb = load_knowledge(knowledge_copy)
    p = portfolio("local_chatbot_testbed.yaml")
    with pytest.raises(EngineError):
        assess(p, kb)
    with pytest.raises(EngineError):
        evaluate_chain(p.saas_applications[0], p.organization, kb.chain("KC-SAAS-001"), kb)
    with pytest.raises(KeyError):
        kb.chain("KC-NOPE-001")
