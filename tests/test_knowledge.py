from __future__ import annotations

from pathlib import Path

import yaml

from saas_ai_tm.knowledge import load_knowledge, manifest_field_paths, validate_knowledge

from .conftest import KNOWLEDGE


def _edit_chain(root: Path, mutate) -> None:  # type: ignore[no-untyped-def]
    path = root / "kill_chains.yaml"
    data = yaml.safe_load(path.read_text())
    mutate(data["kill_chains"][0])
    path.write_text(yaml.safe_dump(data, sort_keys=False))


def test_repository_knowledge_is_clean() -> None:
    report = validate_knowledge(KNOWLEDGE)
    assert report.errors == [], report.errors
    assert report.atlas_release and report.chains == 8 and report.playbooks == 8
    assert report.controls == 15
    assert [i for i in report.issues if i.severity == "warning"] == []


def test_every_control_maps_to_real_atlas_mitigations() -> None:
    kb = load_knowledge(KNOWLEDGE)
    assert kb.atlas is not None
    for ctrl in kb.controls.controls.values():
        for mid in ctrl.atlas_mitigations:
            assert mid in kb.atlas.mitigations


def test_stale_atlas_id_fails(knowledge_copy: Path) -> None:
    _edit_chain(
        knowledge_copy, lambda c: c["kill_chain_steps"][1].update(atlas_technique_id="AML.T0057")
    )
    msgs = [i.message for i in validate_knowledge(knowledge_copy).errors]
    assert any("AML.T0057 not in release" in m for m in msgs)


def test_unknown_condition_field_fails(knowledge_copy: Path) -> None:
    _edit_chain(
        knowledge_copy,
        lambda c: c["trigger_conditions"]["all_of"].append("grounding.moode == 'none'"),
    )
    msgs = [i.message for i in validate_knowledge(knowledge_copy).errors]
    assert any("unknown field 'grounding.moode'" in m for m in msgs)


def test_syntax_error_and_bad_refs_fail(knowledge_copy: Path) -> None:
    def mutate(c: dict) -> None:
        c["amplifiers"][0]["condition"] = "grounding.mode =="
        c["relevant_controls"].append("magic_shield")
        c["native_mitigations"][0]["weight"] = 1
        c["requires_blocks"] = ["no_such_block"]
        c["kill_chain_steps"][0]["step"] = 7

    _edit_chain(knowledge_copy, mutate)
    msgs = "\n".join(i.message for i in validate_knowledge(knowledge_copy).errors)
    assert "does not parse" in msgs
    assert "unknown 'magic_shield'" in msgs
    assert "must be negative" in msgs
    assert "unknown block 'no_such_block'" in msgs
    assert "numbered 1..n" in msgs


def test_playbook_reference_check(knowledge_copy: Path) -> None:
    _edit_chain(knowledge_copy, lambda c: c.update(verification_playbook_id="VP-099"))
    msgs = [i.message for i in validate_knowledge(knowledge_copy).errors]
    assert any("VP-099 not found" in m for m in msgs)


def test_playbook_and_framework_integrity(knowledge_copy: Path) -> None:
    _edit_chain(knowledge_copy, lambda c: c.update(verification_playbook_id="VP-002"))
    _edit_chain(
        knowledge_copy, lambda c: c["governance_mappings"]["owasp_llm"].append("LLM99:2026")
    )
    pb_path = knowledge_copy / "verification_playbooks.yaml"
    pbs = yaml.safe_load(pb_path.read_text())
    pbs["playbooks"][0]["remediation"][0]["control"] = "nope"
    pbs["playbooks"][0]["probes"][0]["testbed"]["pass_when"].append("x ==")
    pbs["playbooks"][0]["probes"][1]["probe_id"] = "VP-001-P1"
    pbs["playbooks"][1]["chain_id"] = "KC-SAAS-999"
    pbs["playbooks"][2]["probes"][0]["probe_id"] = "XX-1"
    pbs["playbooks"][3]["probes"][0].pop("testbed")
    pb_path.write_text(yaml.safe_dump(pbs, sort_keys=False))
    report = validate_knowledge(knowledge_copy)
    msgs = "\n".join(i.message for i in report.errors)
    assert "belongs to" in msgs
    assert "LLM99:2026" in msgs
    assert "unknown control 'nope'" in msgs
    assert "pass_when does not parse" in msgs
    assert "duplicate probe_id" in msgs
    assert "KC-SAAS-999 does not exist" in msgs
    assert "must start with VP-003-" in msgs
    assert any("no automated testbed probe" in i.message for i in report.issues)


def test_scoring_model_checks(knowledge_copy: Path) -> None:
    path = knowledge_copy / "scoring.yaml"
    data = yaml.safe_load(path.read_text())
    del data["risk_matrices"]["low"]
    del data["impact_factors"]["business_criticality"]
    path.write_text(yaml.safe_dump(data))
    msgs = "\n".join(i.message for i in validate_knowledge(knowledge_copy).errors)
    assert "missing risk matrix for appetite 'low'" in msgs
    assert "missing impact factor table 'business_criticality'" in msgs
    data["risk_matrices"]["low"] = {1: ["low"] * 4}
    path.write_text(yaml.safe_dump(data))
    assert "must be 5x5" in validate_knowledge(knowledge_copy).errors[0].message


def test_control_catalogue_must_match_manifest(knowledge_copy: Path) -> None:
    path = knowledge_copy / "compensating_controls.yaml"
    data = yaml.safe_load(path.read_text())
    data["controls"].pop("memory_hardening")
    data["controls"]["extra_control"] = {
        "title": "x",
        "description": "x",
        "atlas_mitigations": ["AML.M9999"],
    }
    path.write_text(yaml.safe_dump(data))
    msgs = "\n".join(i.message for i in validate_knowledge(knowledge_copy).errors)
    assert "no catalogue entry for 'memory_hardening'" in msgs
    assert "'extra_control' is not a manifest field" in msgs
    assert "AML.M9999 not in release" in msgs


def test_missing_atlas_cache_is_an_error(knowledge_copy: Path) -> None:
    (knowledge_copy / "atlas_v6_cache.yaml").unlink()
    msgs = [i.message for i in validate_knowledge(knowledge_copy).errors]
    assert any("sync-atlas" in m for m in msgs)


def test_unloadable_knowledge(tmp_path: Path) -> None:
    report = validate_knowledge(tmp_path)
    assert report.errors and "cannot load" in report.errors[0].message


def test_field_paths_cover_optional_blocks() -> None:
    paths = manifest_field_paths()
    assert "memory_and_persistence.persistent_memory_enabled" in paths
    assert "compensating_controls.memory_hardening" in paths
    assert "compensating_controls.control_evidence" in paths
    assert "derived.handles_regulated_data" in paths


def test_sensitivity_lookup_is_case_insensitive_with_aliases() -> None:
    s = load_knowledge(KNOWLEDGE).sensitivity
    assert s.lookup("PII") is not None and s.lookup("PII")[0] == "pii"  # type: ignore[index]
    assert s.lookup("customer_financial")[0] == "financial"  # type: ignore[index]
    assert s.lookup("nonsense") is None
