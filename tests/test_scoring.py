from __future__ import annotations

from typing import Any

import pytest
import yaml

from saas_ai_tm.engine import evaluate_chain
from saas_ai_tm.knowledge import load_knowledge
from saas_ai_tm.models import Portfolio

from .conftest import EXAMPLES, KNOWLEDGE

KB = load_knowledge(KNOWLEDGE)


def base() -> dict[str, Any]:
    return yaml.safe_load((EXAMPLES / "local_chatbot_testbed.yaml").read_text())


def finding(data: dict[str, Any], chain: str = "KC-SAAS-001"):  # type: ignore[no-untyped-def]
    p = Portfolio.model_validate(data)
    return evaluate_chain(p.saas_applications[0], p.organization, KB.chain(chain), KB)


def test_likelihood_formula_is_transparent() -> None:
    f = finding(base())
    lk = f.likelihood
    # base 2 + no-HITL (2) + no DLP (1) = 5
    assert (lk.base, lk.amplifier_total, lk.mitigation_credit_applied, lk.raw, lk.score) == (
        1,
        3,
        0,
        4,
        4,
    )
    assert {a.weight for a in lk.amplifiers} == {2, 1}


def test_likelihood_clamped_and_mitigation_capped() -> None:
    data = base()
    app = data["saas_applications"][0]
    app["untrusted_inputs"]["auto_summarization_or_background_indexing"] = True
    app["grounding"]["mode"] = "enterprise_wide_connectors"
    assert finding(data).likelihood.raw == 7 and finding(data).likelihood.score == 5
    app["compensating_controls"] = {
        "output_link_and_image_sanitization": True,
        "generative_ai_guardrails": True,
        "restrict_tool_invocation_on_untrusted_data": True,
    }
    lk = finding(data).likelihood
    assert lk.mitigation_credit_available == 3 and lk.mitigation_credit_applied == 2
    assert lk.raw == 5 and lk.score == 5


def test_irrelevant_controls_give_no_credit() -> None:
    data = base()
    data["saas_applications"][0]["compensating_controls"] = {"ai_bill_of_materials": True}
    assert finding(data).likelihood.mitigation_credit_applied == 0


@pytest.mark.parametrize(
    "criticality,labels,privilege,expected",
    [
        ("low", ["public"], "read_only", 1),
        ("medium", ["internal"], "read_only", 2),
        ("high", ["internal"], "read_only", 4),
        ("medium", ["confidential"], "admin", 5),
        ("medium", ["pii"], "read_only", 5),  # level 4 + regulated bonus
        ("critical", ["public"], "read_only", 5),
    ],
)
def test_impact_factors(criticality: str, labels: list[str], privilege: str, expected: int) -> None:
    data = base()
    app = data["saas_applications"][0]
    app["business_criticality"] = criticality
    app["data_classification"] = labels
    ag = app["agentic_capabilities"]
    ag["can_execute_actions"] = privilege != "read_only"
    ag["action_privilege_level"] = privilege
    f = finding(data, "KC-SAAS-003") if privilege != "read_only" else finding(data, "KC-SAAS-001")
    assert f.impact.score == expected


def test_chain_specific_impact_factors_ignore_privilege() -> None:
    data = base()
    app = data["saas_applications"][0]
    app["data_classification"] = ["internal", "confidential"]
    app["business_criticality"] = "low"
    f = finding(data, "KC-SAAS-002")
    assert f.impact.used_factors == ["business_criticality", "data_sensitivity"]
    assert f.impact.factors["action_privilege_level"] == 4  # computed but not used
    assert f.impact.score == 3


@pytest.mark.parametrize(
    "appetite,likelihood,impact,expected",
    [
        ("low", 3, 3, "high"),
        ("moderate", 3, 3, "medium"),
        ("moderate", 4, 3, "high"),
        ("high", 4, 3, "medium"),
    ],
)
def test_risk_appetite_shifts_tier(
    appetite: str, likelihood: int, impact: int, expected: str
) -> None:
    assert KB.scoring.tier(appetite, likelihood, impact) == expected


def test_lower_appetite_is_never_more_lenient() -> None:
    m = KB.scoring.risk_matrices
    for likelihood in range(1, 6):
        for impact in range(1, 6):
            low, mod, high = (
                KB.scoring.rank(m[a][likelihood][impact - 1]) for a in ("low", "moderate", "high")
            )
            assert low >= mod >= high


def test_matrices_are_monotonic() -> None:
    for matrix in KB.scoring.risk_matrices.values():
        for likelihood in range(1, 6):
            for impact in range(1, 6):
                r = KB.scoring.rank(matrix[likelihood][impact - 1])
                if likelihood < 5:
                    assert KB.scoring.rank(matrix[likelihood + 1][impact - 1]) >= r
                if impact < 5:
                    assert KB.scoring.rank(matrix[likelihood][impact]) >= r


def test_unknown_amplifier_policy_ignore() -> None:
    kb = KB.scoring.model_copy(update={"unknown_amplifier_policy": "ignore"})
    original = KB.scoring
    data = base()
    del data["saas_applications"][0]["memory_and_persistence"]
    try:
        KB.scoring = kb
        f = finding(data, "KC-SAAS-004")
        assert all(not a.assumed for a in f.likelihood.amplifiers)
    finally:
        KB.scoring = original
    f = finding(data, "KC-SAAS-004")
    assert any(a.assumed for a in f.likelihood.amplifiers)
