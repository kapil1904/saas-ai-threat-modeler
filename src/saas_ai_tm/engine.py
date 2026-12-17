"""Core evaluation: capabilities → kill chains → deterministic, explainable risk scores.

For each application and each kill chain the engine:

1. builds a fact context from the manifest (plus ``derived.*`` facts);
2. evaluates trigger conditions with the safe evaluator (``triggered``,
   ``indeterminate`` when a needed fact is unknown, or ``not_triggered``);
3. scores likelihood = base + amplifiers - capped mitigation credit, and impact from the
   chain's selected impact factors;
4. maps (likelihood, impact) to a tier through the explicit matrix for the
   organisation's risk appetite;
5. resolves every step to live MITRE ATLAS metadata, and shows which ATLAS mitigations
   are covered by enabled compensating controls and which are missing.

The output is fully deterministic: no timestamps, stable ordering, and a SHA-256 of the
manifest so identical inputs produce byte-identical results.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from saas_ai_tm import __version__
from saas_ai_tm.atlas_loader import AtlasKnowledge
from saas_ai_tm.knowledge import KillChain, KnowledgeBase
from saas_ai_tm.models import Framework, Organization, Portfolio, SaaSApplication
from saas_ai_tm.safe_eval import UnknownFact, evaluate_bool

Status = Literal["triggered", "indeterminate", "not_triggered"]
_FRAMEWORK_KEYS = {
    Framework.OWASP_LLM.value: "owasp_llm",
    Framework.OWASP_AGENTIC.value: "owasp_agentic",
    Framework.NIST_AI_RMF.value: "nist_ai_rmf",
}


class EngineError(RuntimeError):
    pass


# --------------------------------------------------------------------------------------
# Output contracts
# --------------------------------------------------------------------------------------


class ConditionResult(BaseModel):
    condition: str
    result: Literal["true", "false", "unknown"]
    unknown_fact: str | None = None


class AppliedWeight(BaseModel):
    source: Literal["amplifier", "control", "native"]
    condition_or_control: str
    weight: int
    reason: str
    assumed: bool = False


class LikelihoodBreakdown(BaseModel):
    base: int
    amplifiers: list[AppliedWeight]
    mitigations: list[AppliedWeight]
    amplifier_total: int
    mitigation_credit_available: int
    mitigation_credit_applied: int
    raw: int
    score: int


class ImpactBreakdown(BaseModel):
    factors: dict[str, int]
    used_factors: list[str]
    regulated_data_bonus: int
    score: int


class AtlasRef(BaseModel):
    id: str
    name: str
    url: str


class MitigationCoverage(BaseModel):
    id: str
    name: str
    url: str
    covered_by: list[str]


class ResolvedStep(BaseModel):
    step: int
    from_zone: str
    to_zone: str
    technique: AtlasRef
    tactics: list[str]
    alternatives: list[AtlasRef]
    description: str
    atlas_mitigations: list[MitigationCoverage]


class ControlRef(BaseModel):
    key: str
    title: str
    atlas_mitigations: list[str]
    evidence: str | None = None


class GovernanceRef(BaseModel):
    id: str
    title: str


class Finding(BaseModel):
    app_id: str
    app_name: str
    chain_id: str
    chain_name: str
    summary: str
    status: Status
    partial_evaluation: bool
    missing_blocks: list[str]
    triggers: list[ConditionResult]
    unknown_facts: list[str]
    likelihood: LikelihoodBreakdown
    impact: ImpactBreakdown
    tier: str
    risk_score: int
    steps: list[ResolvedStep]
    controls_enabled: list[ControlRef]
    controls_recommended: list[ControlRef]
    atlas_mitigations_covered: list[str]
    atlas_mitigations_missing: list[str]
    verification_playbook_id: str
    verification_playbook_title: str
    governance: dict[str, list[GovernanceRef]]


class AppSummary(BaseModel):
    app_id: str
    app_name: str
    vendor: str
    business_criticality: str
    highest_tier: str | None
    findings: int
    indeterminate: int
    not_triggered: list[str]


class AssessmentMeta(BaseModel):
    tool_version: str
    manifest_path: str
    manifest_sha256: str
    organization: str
    risk_appetite: str
    target_frameworks: list[str]
    atlas_release: str
    atlas_format_version: str
    atlas_sha256: str
    kill_chain_library: str
    playbook_library: str
    scoring_model: str


class Assessment(BaseModel):
    meta: AssessmentMeta
    tier_counts: dict[str, int]
    applications: list[AppSummary]
    findings: list[Finding] = Field(description="Triggered and indeterminate findings, ranked.")


# --------------------------------------------------------------------------------------
# Fact context
# --------------------------------------------------------------------------------------


def derived_facts(app: SaaSApplication, kb: KnowledgeBase) -> dict[str, Any]:
    levels: list[int] = []
    regulated = False
    for label in app.data_classification:
        hit = kb.sensitivity.lookup(label)
        if hit is None:
            levels.append(kb.sensitivity.default_level)
        else:
            levels.append(hit[1].level)
            regulated = regulated or hit[1].regulated
    return {
        "max_data_sensitivity": max(levels) if levels else kb.sensitivity.default_level,
        "handles_regulated_data": regulated,
        "untrusted_content_reaches_model": bool(
            app.untrusted_inputs.accepts_external_content
            or app.grounding.web_browsing_or_live_url_fetch
        ),
    }


def build_context(app: SaaSApplication, kb: KnowledgeBase) -> dict[str, Any]:
    ctx = app.model_dump(mode="json")
    ctx["derived"] = derived_facts(app, kb)
    return ctx


def _check(expr: str, ctx: dict[str, Any]) -> ConditionResult:
    try:
        ok = evaluate_bool(expr, ctx)
    except UnknownFact as exc:
        return ConditionResult(condition=expr, result="unknown", unknown_fact=exc.path)
    return ConditionResult(condition=expr, result="true" if ok else "false")


# --------------------------------------------------------------------------------------
# Evaluation
# --------------------------------------------------------------------------------------


def _status(chain: KillChain, ctx: dict[str, Any]) -> tuple[Status, list[ConditionResult]]:
    all_res = [_check(c, ctx) for c in chain.trigger_conditions.all_of]
    any_res = [_check(c, ctx) for c in chain.trigger_conditions.any_of]
    results = all_res + any_res
    if any(r.result == "false" for r in all_res):
        return "not_triggered", results
    any_ok: bool | None = True
    if any_res:
        if any(r.result == "true" for r in any_res):
            any_ok = True
        elif any(r.result == "unknown" for r in any_res):
            any_ok = None
        else:
            any_ok = False
    if any_ok is False:
        return "not_triggered", results
    if any_ok is None or any(r.result == "unknown" for r in all_res):
        return "indeterminate", results
    return "triggered", results


def _clamp(v: int, lo: int = 1, hi: int = 5) -> int:
    return max(lo, min(hi, v))


def _likelihood(
    chain: KillChain, app: SaaSApplication, ctx: dict[str, Any], kb: KnowledgeBase
) -> tuple[LikelihoodBreakdown, list[str]]:
    unknown: list[str] = []
    amps: list[AppliedWeight] = []
    for amp in chain.amplifiers:
        res = _check(amp.condition, ctx)
        assumed = False
        if res.result == "unknown":
            unknown.append(res.unknown_fact or amp.condition)
            if kb.scoring.unknown_amplifier_policy != "assume_present":
                continue
            assumed = True
        elif res.result == "false":
            continue
        reason = amp.reason + (" (fact unknown: assumed present)" if assumed else "")
        amps.append(
            AppliedWeight(
                source="amplifier",
                condition_or_control=amp.condition,
                weight=amp.weight,
                reason=reason,
                assumed=assumed,
            )
        )

    mits: list[AppliedWeight] = []
    enabled = set(app.compensating_controls.enabled())
    for key in chain.relevant_controls:
        if key in enabled:
            mits.append(
                AppliedWeight(
                    source="control",
                    condition_or_control=key,
                    weight=-kb.scoring.control_credit,
                    reason=kb.controls.controls[key].title,
                )
            )
    for nm in chain.native_mitigations:
        res = _check(nm.condition, ctx)
        if res.result == "true":
            mits.append(
                AppliedWeight(
                    source="native",
                    condition_or_control=nm.condition,
                    weight=nm.weight,
                    reason=nm.reason,
                )
            )
        elif res.result == "unknown":
            unknown.append(res.unknown_fact or nm.condition)

    amp_total = sum(a.weight for a in amps)
    available = -sum(m.weight for m in mits)
    applied = min(kb.scoring.max_mitigation_credit, available)
    raw = chain.base_likelihood + amp_total - applied
    return (
        LikelihoodBreakdown(
            base=chain.base_likelihood,
            amplifiers=amps,
            mitigations=mits,
            amplifier_total=amp_total,
            mitigation_credit_available=available,
            mitigation_credit_applied=applied,
            raw=raw,
            score=_clamp(raw),
        ),
        unknown,
    )


def _impact(
    chain: KillChain, app: SaaSApplication, ctx: dict[str, Any], kb: KnowledgeBase
) -> ImpactBreakdown:
    tables = kb.scoring.impact_factors
    ag = app.agentic_capabilities
    factors = {
        "business_criticality": tables["business_criticality"][str(app.business_criticality)],
        "data_sensitivity": int(ctx["derived"]["max_data_sensitivity"]),
        "action_privilege_level": (
            tables["action_privilege_level"][str(ag.action_privilege_level)]
            if ag.can_execute_actions
            else 1
        ),
    }
    used = list(chain.impact_factors)
    bonus = (
        kb.scoring.regulated_data_bonus
        if ctx["derived"]["handles_regulated_data"] and "data_sensitivity" in used
        else 0
    )
    return ImpactBreakdown(
        factors=factors,
        used_factors=used,
        regulated_data_bonus=bonus,
        score=_clamp(max(factors[f] for f in used) + bonus),
    )


def _ref(atlas: AtlasKnowledge, tid: str) -> AtlasRef:
    return AtlasRef(id=tid, name=atlas.display_name(tid), url=atlas.technique(tid)["url"])


def _steps(
    chain: KillChain, atlas: AtlasKnowledge, enabled_cover: dict[str, list[str]]
) -> list[ResolvedStep]:
    out = []
    for s in chain.kill_chain_steps:
        mit_ids: set[str] = set()
        for tid in [s.atlas_technique_id, *s.alt_atlas_technique_ids]:
            mit_ids |= set(atlas.mitigations_for(tid))
        mitigations = [
            MitigationCoverage(
                id=m,
                name=atlas.mitigation(m)["name"],
                url=atlas.mitigation(m)["url"],
                covered_by=enabled_cover.get(m, []),
            )
            for m in sorted(mit_ids)
        ]
        out.append(
            ResolvedStep(
                step=s.step,
                from_zone=s.boundary.from_zone,
                to_zone=s.boundary.to_zone,
                technique=_ref(atlas, s.atlas_technique_id),
                tactics=atlas.tactic_names(s.atlas_technique_id),
                alternatives=[_ref(atlas, a) for a in s.alt_atlas_technique_ids],
                description=s.description,
                atlas_mitigations=mitigations,
            )
        )
    return out


def evaluate_chain(
    app: SaaSApplication,
    org: Organization,
    chain: KillChain,
    kb: KnowledgeBase,
    ctx: dict[str, Any] | None = None,
) -> Finding:
    if kb.atlas is None:
        raise EngineError(kb.atlas_error or "ATLAS cache unavailable; run `saas-ai-tm sync-atlas`")
    ctx = ctx if ctx is not None else build_context(app, kb)
    status, triggers = _status(chain, ctx)
    likelihood, unknown = _likelihood(chain, app, ctx, kb)
    impact = _impact(chain, app, ctx, kb)
    tier = kb.scoring.tier(str(org.risk_appetite), likelihood.score, impact.score)

    enabled = app.compensating_controls.enabled()
    evidence = app.compensating_controls.control_evidence
    enabled_cover: dict[str, list[str]] = {}
    for key in enabled:
        for mid in kb.controls.controls[key].atlas_mitigations:
            enabled_cover.setdefault(mid, []).append(key)
    steps = _steps(chain, kb.atlas, enabled_cover)
    chain_mits = sorted({m.id for s in steps for m in s.atlas_mitigations})
    covered = [m for m in chain_mits if m in enabled_cover]
    missing = [m for m in chain_mits if m not in enabled_cover]

    def cref(key: str) -> ControlRef:
        c = kb.controls.controls[key]
        return ControlRef(
            key=key,
            title=c.title,
            atlas_mitigations=c.atlas_mitigations,
            evidence=evidence.get(key),
        )

    # Recommend: the chain's relevant controls that are off, then any catalogue control
    # that would cover a still-missing ATLAS mitigation for this chain.
    recommended = [k for k in chain.relevant_controls if k not in enabled]
    for key, ctrl in kb.controls.controls.items():
        if (
            key not in enabled
            and key not in recommended
            and set(ctrl.atlas_mitigations) & set(missing)
        ):
            recommended.append(key)

    targets = {_FRAMEWORK_KEYS[f] for f in org.target_frameworks if f in _FRAMEWORK_KEYS}
    governance = {
        fw: [GovernanceRef(id=i, title=kb.frameworks.title(fw, i)) for i in ids]
        for fw, ids in chain.governance_mappings.model_dump().items()
        if fw in targets
    }
    missing_blocks = [b for b in chain.requires_blocks if getattr(app, b) is None]
    unknown_all = sorted({*(t.unknown_fact for t in triggers if t.unknown_fact), *unknown})
    playbook = kb.playbooks.by_id()[chain.verification_playbook_id]
    return Finding(
        app_id=app.app_id,
        app_name=app.app_name,
        chain_id=chain.chain_id,
        chain_name=chain.name,
        summary=chain.summary,
        status=status,
        partial_evaluation=bool(missing_blocks or unknown_all),
        missing_blocks=missing_blocks,
        triggers=triggers,
        unknown_facts=unknown_all,
        likelihood=likelihood,
        impact=impact,
        tier=tier,
        risk_score=likelihood.score * impact.score,
        steps=steps,
        controls_enabled=[cref(k) for k in chain.relevant_controls if k in enabled],
        controls_recommended=[cref(k) for k in recommended],
        atlas_mitigations_covered=covered,
        atlas_mitigations_missing=missing,
        verification_playbook_id=playbook.playbook_id,
        verification_playbook_title=playbook.title,
        governance=governance,
    )


def assess(
    portfolio: Portfolio,
    kb: KnowledgeBase,
    manifest_path: Path | None = None,
    manifest_bytes: bytes | None = None,
) -> Assessment:
    if kb.atlas is None:
        raise EngineError(kb.atlas_error or "ATLAS cache unavailable; run `saas-ai-tm sync-atlas`")
    org = portfolio.organization
    findings: list[Finding] = []
    summaries: list[AppSummary] = []
    for app in portfolio.saas_applications:
        ctx = build_context(app, kb)
        app_findings = [evaluate_chain(app, org, c, kb, ctx) for c in kb.kill_chains.kill_chains]
        live = [f for f in app_findings if f.status != "not_triggered"]
        findings.extend(live)
        tiers = [f.tier for f in live if f.status == "triggered"]
        summaries.append(
            AppSummary(
                app_id=app.app_id,
                app_name=app.app_name,
                vendor=app.vendor,
                business_criticality=str(app.business_criticality),
                highest_tier=max(tiers, key=kb.scoring.rank) if tiers else None,
                findings=sum(1 for f in live if f.status == "triggered"),
                indeterminate=sum(1 for f in live if f.status == "indeterminate"),
                not_triggered=[f.chain_id for f in app_findings if f.status == "not_triggered"],
            )
        )

    findings.sort(
        key=lambda f: (
            -kb.scoring.rank(f.tier),
            -f.impact.score,
            -f.likelihood.score,
            -f.likelihood.raw,
            f.status != "triggered",
            f.app_id,
            f.chain_id,
        )
    )
    summaries.sort(
        key=lambda s: (
            -(kb.scoring.rank(s.highest_tier) if s.highest_tier else -1),
            s.app_id,
        )
    )
    counts: dict[str, int] = {t: 0 for t in reversed(kb.scoring.tier_order)}
    for f in findings:
        if f.status == "triggered":
            counts[f.tier] += 1

    src = kb.atlas.source
    meta = AssessmentMeta(
        tool_version=__version__,
        manifest_path=str(manifest_path) if manifest_path else "<in-memory>",
        manifest_sha256=hashlib.sha256(manifest_bytes).hexdigest() if manifest_bytes else "",
        organization=org.name,
        risk_appetite=str(org.risk_appetite),
        target_frameworks=[str(f) for f in org.target_frameworks],
        atlas_release=str(src.get("release", "")),
        atlas_format_version=str(src.get("format_version", "")),
        atlas_sha256=str(src.get("sha256", "")),
        kill_chain_library=kb.kill_chains.library_version,
        playbook_library=kb.playbooks.library_version,
        scoring_model=kb.scoring.model_version,
    )
    return Assessment(meta=meta, tier_counts=counts, applications=summaries, findings=findings)
