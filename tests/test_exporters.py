from __future__ import annotations

import csv
import json
from pathlib import Path

import yaml

from saas_ai_tm.engine import assess
from saas_ai_tm.exporters import grc_exporter, markdown_reporter
from saas_ai_tm.graph_builder import (
    build_graph,
    kill_chain_mermaid,
    trust_boundary_mermaid,
    zone_class,
)
from saas_ai_tm.knowledge import load_knowledge
from saas_ai_tm.models import Portfolio
from saas_ai_tm.verify import InProcessClient, run

from .conftest import EXAMPLES, KNOWLEDGE
from .test_verify import config_copy

KB = load_knowledge(KNOWLEDGE)


def portfolio(name: str) -> Portfolio:
    return Portfolio.model_validate(yaml.safe_load((EXAMPLES / name).read_text()))


def test_every_chain_path_is_connected() -> None:
    for chain in KB.kill_chains.kill_chains:
        steps = chain.kill_chain_steps
        zones = {steps[0].boundary.from_zone}
        for s in steps:
            assert s.boundary.from_zone in zones, (chain.chain_id, s.step)
            zones.add(s.boundary.to_zone)


def test_trust_graph_merges_shared_boundaries() -> None:
    a = assess(portfolio("local_chatbot_testbed.yaml"), KB)
    g = build_graph(a.findings)
    edge = next(
        e
        for (src, dst), e in g.edges.items()
        if g.nodes[src] == "AI model & agent" and g.nodes[dst] == "Tools & connectors"
    )
    assert edge.chains == {"KC-SAAS-001", "KC-SAAS-003"}
    assert edge.worst_tier == "critical"
    assert zone_class("External untrusted source") == "external"
    assert zone_class("Requesting user") == "user"


def test_mermaid_output_is_well_formed() -> None:
    a = assess(portfolio("local_chatbot_testbed.yaml"), KB)
    tb = trust_boundary_mermaid(a.findings)
    assert tb.startswith("flowchart LR")
    edges = [ln for ln in tb.splitlines() if "-->|" in ln]
    styles = [ln for ln in tb.splitlines() if ln.strip().startswith("linkStyle")]
    assert len(edges) == len(styles) > 0
    kc = kill_chain_mermaid(a.findings[0])
    assert "AML.T" in kc and '"' not in kc.split('|"')[1].split('"|')[0]
    assert trust_boundary_mermaid([]).startswith("flowchart LR\n    none")


def test_reports_written_with_traceability(tmp_path: Path) -> None:
    p = portfolio("local_chatbot_testbed.yaml")
    a = assess(p, KB, EXAMPLES / "local_chatbot_testbed.yaml", b"x")
    v = run(InProcessClient(config_copy(tmp_path, "insecure")), KB)
    out = tmp_path / "out"
    paths = markdown_reporter.export(a, p, KB, out, v) + grc_exporter.export(a, KB, out, v)
    assert {x.name for x in paths} == {
        "engineering_threat_model.md",
        "engineering_threat_model.html",
        "risk_register.json",
        "risk_register.csv",
        "framework_crosswalk.csv",
    }
    md = (out / "engineering_threat_model.md").read_text()
    assert md.count("```mermaid") == 1 + len(a.findings)
    for f in a.findings:
        assert f'### <a id="local-chatbot-insecure-{f.chain_id.lower()}"></a>' in md
    assert "VP-001-P1 (last result: **FAIL**)" in md or "last result: **FAIL**" in md
    assert "AML.T0077" in md and "LLM01:2026" in md and "Framework crosswalk" in md
    html = (out / "engineering_threat_model.html").read_text()
    assert html.count('<pre class="mermaid">') == md.count("```mermaid")
    assert '<a id="local-chatbot-insecure-kc-saas-001"></a>' in html
    assert "<script>alert" not in html

    rows = list(csv.DictReader((out / "risk_register.csv").open()))
    assert [r["priority_rank"] for r in rows] == [str(i) for i in range(1, len(rows) + 1)]
    r1 = next(r for r in rows if r["chain_id"] == "KC-SAAS-001")
    assert r1["risk_id"] == "RISK-local-chatbot-insecure-001"
    assert r1["verification_result"] == "VP-001-P1=FAIL; VP-001-P2=FAIL"
    assert "AML.T0051.001" in r1["atlas_techniques"]
    assert r1["atlas_mitigations_covered"] == ""  # empty cells are not prefixed
    assert r1["risk_owner"] == r1["treatment_decision"] == ""
    reg = json.loads((out / "risk_register.json").read_text())
    assert reg["columns"] == grc_exporter.REGISTER_COLUMNS and len(reg["risks"]) == len(rows)
    cross = list(csv.DictReader((out / "framework_crosswalk.csv").open()))
    assert any(
        c["item_id"] == "ASI06" and "local-chatbot-insecure" in c["triggered_in_apps"]
        for c in cross
    )


def test_inherent_vs_residual_in_register() -> None:
    a = assess(portfolio("local_chatbot_testbed_hardened.yaml"), KB)
    rows = grc_exporter.register_rows(a, KB)
    r = next(x for x in rows if x["chain_id"] == "KC-SAAS-001")
    assert r["residual_tier"] == "low"
    assert r["inherent_likelihood"] >= r["residual_likelihood"]
    assert r["verification_result"] == "not run"
    assert "output_link_and_image_sanitization:" in r["control_evidence"]


def test_csv_formula_injection_neutralised() -> None:
    text = grc_exporter._csv([{"a": "=HYPERLINK(1)", "b": "-x", "c": ""}], ["a", "b", "c"])
    assert "'=HYPERLINK(1)" in text and "'-x" in text and text.strip().endswith(",")


def test_report_without_findings_and_with_gaps(tmp_path: Path) -> None:
    p = portfolio("multi_saas_enterprise.yaml")
    a = assess(p, KB)
    md = markdown_reporter.render_markdown(a, p, KB)
    assert "No kill chains triggered for this application." in md  # marketing writer
    assert "itsm-agent-01 | KC-SAAS-008 | indeterminate | extensions_and_supply_chain" in md
    h = portfolio("local_chatbot_testbed_hardened.yaml")
    md2 = markdown_reporter.render_markdown(assess(h, KB), h, KB)
    assert "already enabled" in md2
    assert "None. Every kill chain was evaluated with complete information." in md2
