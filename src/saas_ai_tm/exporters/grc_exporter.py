"""GRC risk register (JSON + CSV) and governance crosswalk.

Every register row traces app → kill chain → ATLAS techniques/mitigations → controls →
verification playbook (and result, when supplied) → OWASP / NIST mappings. Ownership and
treatment columns are left blank for the risk owner to complete.
"""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any

from saas_ai_tm.engine import Assessment, Finding
from saas_ai_tm.knowledge import KnowledgeBase
from saas_ai_tm.verify import VerifyReport

REGISTER_COLUMNS = [
    "risk_id",
    "app_id",
    "app_name",
    "vendor",
    "business_criticality",
    "chain_id",
    "risk_title",
    "risk_statement",
    "status",
    "evaluation",
    "inherent_likelihood",
    "inherent_tier",
    "residual_likelihood",
    "impact",
    "residual_risk_score",
    "residual_tier",
    "priority_rank",
    "atlas_techniques",
    "atlas_tactics",
    "atlas_mitigations_covered",
    "atlas_mitigations_missing",
    "controls_in_place",
    "control_evidence",
    "recommended_controls",
    "top_remediation",
    "owasp_llm",
    "owasp_agentic",
    "nist_ai_rmf",
    "verification_playbook",
    "verification_result",
    "unknown_facts",
    "risk_owner",
    "treatment_decision",
    "target_date",
    "notes",
]

_FW_NAMES = {
    "owasp_llm": "owasp_llm",
    "owasp_agentic": "owasp_agentic",
    "nist_ai_rmf": "nist_ai_rmf",
}


def _clamp(v: int) -> int:
    return max(1, min(5, v))


def verification_by_chain(report: VerifyReport | None) -> dict[str, str]:
    if report is None:
        return {}
    out: dict[str, list[str]] = {}
    for r in report.results:
        out.setdefault(r.chain_id, []).append(f"{r.probe_id}={r.outcome.upper()}")
    return {k: "; ".join(v) for k, v in out.items()}


def register_rows(
    assessment: Assessment, kb: KnowledgeBase, verification: VerifyReport | None = None
) -> list[dict[str, Any]]:
    results = verification_by_chain(verification)
    playbooks = kb.playbooks.by_id()
    appetite = assessment.meta.risk_appetite
    rows = []
    for rank, f in enumerate(assessment.findings, 1):
        inherent_l = _clamp(f.likelihood.base + f.likelihood.amplifier_total)
        pb = playbooks[f.verification_playbook_id]
        top = sorted(pb.remediation, key=lambda r: r.priority)
        rows.append(
            {
                "risk_id": f"RISK-{f.app_id}-{f.chain_id.split('-')[-1]}",
                "app_id": f.app_id,
                "app_name": f.app_name,
                "vendor": next(a.vendor for a in assessment.applications if a.app_id == f.app_id),
                "business_criticality": next(
                    a.business_criticality for a in assessment.applications if a.app_id == f.app_id
                ),
                "chain_id": f.chain_id,
                "risk_title": f.chain_name,
                "risk_statement": f.summary,
                "status": f.status,
                "evaluation": "partial" if f.partial_evaluation else "complete",
                "inherent_likelihood": inherent_l,
                "inherent_tier": kb.scoring.tier(appetite, inherent_l, f.impact.score),
                "residual_likelihood": f.likelihood.score,
                "impact": f.impact.score,
                "residual_risk_score": f.risk_score,
                "residual_tier": f.tier,
                "priority_rank": rank,
                "atlas_techniques": "; ".join(
                    f"{s.technique.id} {s.technique.name}" for s in f.steps
                ),
                "atlas_tactics": "; ".join(sorted({t for s in f.steps for t in s.tactics})),
                "atlas_mitigations_covered": "; ".join(f.atlas_mitigations_covered),
                "atlas_mitigations_missing": "; ".join(f.atlas_mitigations_missing),
                "controls_in_place": "; ".join(c.key for c in f.controls_enabled),
                "control_evidence": "; ".join(
                    f"{c.key}: {c.evidence}" for c in f.controls_enabled if c.evidence
                ),
                "recommended_controls": "; ".join(c.key for c in f.controls_recommended),
                "top_remediation": " | ".join(f"P{r.priority}: {r.action}" for r in top[:3]),
                "owasp_llm": "; ".join(
                    f"{g.id} {g.title}" for g in f.governance.get("owasp_llm", [])
                ),
                "owasp_agentic": "; ".join(
                    f"{g.id} {g.title}" for g in f.governance.get("owasp_agentic", [])
                ),
                "nist_ai_rmf": "; ".join(g.id for g in f.governance.get("nist_ai_rmf", [])),
                "verification_playbook": f"{pb.playbook_id} {pb.title}",
                "verification_result": results.get(f.chain_id, "not run"),
                "unknown_facts": "; ".join(f.unknown_facts),
                "risk_owner": "",
                "treatment_decision": "",
                "target_date": "",
                "notes": "",
            }
        )
    return rows


def crosswalk_rows(kb: KnowledgeBase, findings: list[Finding]) -> list[dict[str, str]]:
    """One row per (kill chain, framework item), with the apps where it is live."""
    live: dict[str, set[str]] = {}
    for f in findings:
        if f.status == "triggered":
            live.setdefault(f.chain_id, set()).add(f.app_id)
    rows = []
    for chain in kb.kill_chains.kill_chains:
        steps = "; ".join(s.atlas_technique_id for s in chain.kill_chain_steps)
        for fw_key, ids in chain.governance_mappings.model_dump().items():
            fw = kb.frameworks.frameworks[_FW_NAMES[fw_key]]
            for item in ids:
                rows.append(
                    {
                        "chain_id": chain.chain_id,
                        "chain_name": chain.name,
                        "atlas_techniques": steps,
                        "framework": f"{fw.name} ({fw.edition})",
                        "item_id": item,
                        "item_title": fw.items[item],
                        "triggered_in_apps": "; ".join(sorted(live.get(chain.chain_id, set()))),
                    }
                )
    return rows


def _csv(rows: list[dict[str, Any]], columns: list[str]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=columns, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        # Neutralise spreadsheet formula injection in free-text cells.
        writer.writerow(
            {
                k: ("'" + v if isinstance(v, str) and v and v[0] in "=+-@" else v)
                for k, v in row.items()
            }
        )
    return buf.getvalue()


def export(
    assessment: Assessment,
    kb: KnowledgeBase,
    out_dir: Path,
    verification: VerifyReport | None = None,
) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    rows = register_rows(assessment, kb, verification)
    cross = crosswalk_rows(kb, assessment.findings)
    register_json = {
        "meta": assessment.meta.model_dump(),
        "tier_counts": assessment.tier_counts,
        "columns": REGISTER_COLUMNS,
        "risks": rows,
    }
    paths = {
        "risk_register.json": json.dumps(register_json, indent=2) + "\n",
        "risk_register.csv": _csv(rows, REGISTER_COLUMNS),
        "framework_crosswalk.csv": _csv(
            cross,
            [
                "chain_id",
                "chain_name",
                "atlas_techniques",
                "framework",
                "item_id",
                "item_title",
                "triggered_in_apps",
            ],
        ),
    }
    written = []
    for name, text in paths.items():
        p = out_dir / name
        p.write_text(text, encoding="utf-8")
        written.append(p)
    return written
