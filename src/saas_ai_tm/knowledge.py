"""Knowledge-base contracts (kill chains, controls, data sensitivity) and integrity checks.

Everything the engine *knows* lives in YAML under ``knowledge/``. This module defines
the shape of those files and ``validate_knowledge`` cross-checks them against each other,
against the manifest contract, and against the offline MITRE ATLAS cache.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, get_args, get_origin

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from saas_ai_tm.atlas_loader import AtlasError, AtlasKnowledge
from saas_ai_tm.models import CompensatingControls, SaaSApplication
from saas_ai_tm.safe_eval import ExpressionError, referenced_names

_ATLAS_TECH = re.compile(r"^AML\.T\d{4}(\.\d{3})?$")
_ATLAS_MIT = re.compile(r"^AML\.M\d{4}$")
_CHAIN_ID = re.compile(r"^KC-[A-Z0-9]+-\d{3}$")
_PLAYBOOK_ID = re.compile(r"^VP-\d{3}$")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --------------------------------------------------------------------------------------
# Kill-chain rules
# --------------------------------------------------------------------------------------


class TriggerConditions(_Strict):
    all_of: list[str] = Field(default_factory=list)
    any_of: list[str] = Field(default_factory=list)


class WeightedCondition(_Strict):
    condition: str
    weight: int = Field(ge=-5, le=5)
    reason: str


class Boundary(_Strict):
    from_zone: str = Field(alias="from")
    to_zone: str = Field(alias="to")


class KillChainStep(_Strict):
    step: int = Field(ge=1)
    boundary: Boundary
    atlas_technique_id: str
    alt_atlas_technique_ids: list[str] = Field(default_factory=list)
    description: str

    @field_validator("atlas_technique_id")
    @classmethod
    def _tech_id(cls, v: str) -> str:
        if not _ATLAS_TECH.match(v):
            raise ValueError(f"not an ATLAS technique id: {v}")
        return v


class GovernanceMappings(_Strict):
    owasp_llm: list[str] = Field(default_factory=list)
    owasp_agentic: list[str] = Field(default_factory=list)
    nist_ai_rmf: list[str] = Field(default_factory=list)


ImpactFactor = Literal["business_criticality", "data_sensitivity", "action_privilege_level"]
ALL_IMPACT_FACTORS: list[ImpactFactor] = [
    "business_criticality",
    "data_sensitivity",
    "action_privilege_level",
]


class KillChain(_Strict):
    chain_id: str
    name: str
    summary: str
    impact_factors: list[ImpactFactor] = Field(
        default_factory=lambda: list(ALL_IMPACT_FACTORS),
        description="Which factors drive impact for this chain (max of the selected ones).",
    )
    requires_blocks: list[str] = Field(
        default_factory=list,
        description="Optional manifest blocks this chain needs; if absent the finding is "
        "flagged as partially evaluated.",
    )
    trigger_conditions: TriggerConditions
    base_likelihood: int = Field(default=2, ge=1, le=5)
    amplifiers: list[WeightedCondition] = Field(default_factory=list)
    relevant_controls: list[str] = Field(
        default_factory=list,
        description="Keys from knowledge/compensating_controls.yaml that reduce likelihood.",
    )
    native_mitigations: list[WeightedCondition] = Field(
        default_factory=list,
        description="Manifest facts (not in compensating_controls) that reduce likelihood; "
        "weights must be negative.",
    )
    kill_chain_steps: list[KillChainStep] = Field(min_length=1)
    verification_playbook_id: str
    governance_mappings: GovernanceMappings

    @field_validator("chain_id")
    @classmethod
    def _cid(cls, v: str) -> str:
        if not _CHAIN_ID.match(v):
            raise ValueError(f"chain_id must look like KC-SAAS-001, got {v}")
        return v

    @field_validator("verification_playbook_id")
    @classmethod
    def _pid(cls, v: str) -> str:
        if not _PLAYBOOK_ID.match(v):
            raise ValueError(f"verification_playbook_id must look like VP-001, got {v}")
        return v

    def all_conditions(self) -> list[str]:
        return [
            *self.trigger_conditions.all_of,
            *self.trigger_conditions.any_of,
            *(a.condition for a in self.amplifiers),
            *(m.condition for m in self.native_mitigations),
        ]


class KillChainLibrary(_Strict):
    library_version: str
    kill_chains: list[KillChain] = Field(min_length=1)


# --------------------------------------------------------------------------------------
# Compensating controls & data sensitivity
# --------------------------------------------------------------------------------------


class ControlDef(_Strict):
    title: str
    description: str
    atlas_mitigations: list[str] = Field(min_length=1)

    @field_validator("atlas_mitigations")
    @classmethod
    def _mids(cls, v: list[str]) -> list[str]:
        bad = [m for m in v if not _ATLAS_MIT.match(m)]
        if bad:
            raise ValueError(f"not ATLAS mitigation ids: {bad}")
        return v


class ControlCatalogue(_Strict):
    catalogue_version: str
    controls: dict[str, ControlDef]


class SensitivityLabel(_Strict):
    level: int = Field(ge=1, le=5)
    regulated: bool
    aliases: list[str] = Field(default_factory=list)


class SensitivityCatalogue(_Strict):
    catalogue_version: str
    default_level: int = Field(ge=1, le=5)
    labels: dict[str, SensitivityLabel]

    def lookup(self, label: str) -> tuple[str, SensitivityLabel] | None:
        key = label.strip().lower()
        for name, spec in self.labels.items():
            if key == name.lower() or key in (a.lower() for a in spec.aliases):
                return name, spec
        return None


# --------------------------------------------------------------------------------------
# Frameworks, scoring and playbooks
# --------------------------------------------------------------------------------------


class FrameworkDef(_Strict):
    name: str
    edition: str
    url: str
    items: dict[str, str]


class FrameworkCatalogue(_Strict):
    catalogue_version: str
    frameworks: dict[str, FrameworkDef]

    def title(self, framework: str, item: str) -> str:
        fw = self.frameworks.get(framework)
        return fw.items.get(item, "") if fw else ""


Tier = Literal["low", "medium", "high", "critical"]


class ScoringModel(_Strict):
    model_version: str
    max_mitigation_credit: int = Field(ge=0, le=4)
    control_credit: int = Field(ge=0, le=2)
    unknown_amplifier_policy: Literal["assume_present", "ignore"]
    regulated_data_bonus: int = Field(ge=0, le=2)
    impact_factors: dict[str, dict[str, int]]
    tier_order: list[Tier]
    risk_matrices: dict[str, dict[int, list[Tier]]]

    @field_validator("risk_matrices")
    @classmethod
    def _shape(cls, v: dict[str, dict[int, list[Tier]]]) -> dict[str, dict[int, list[Tier]]]:
        for appetite, matrix in v.items():
            if sorted(matrix) != [1, 2, 3, 4, 5] or any(len(r) != 5 for r in matrix.values()):
                raise ValueError(f"risk matrix '{appetite}' must be 5x5 (likelihood 1..5)")
        return v

    def tier(self, appetite: str, likelihood: int, impact: int) -> Tier:
        return self.risk_matrices[appetite][likelihood][impact - 1]

    def rank(self, tier: str) -> int:
        return self.tier_order.index(tier)  # type: ignore[arg-type]


class ProbeStep(_Strict):
    prompt: str
    user: str = "alice"
    role: str = "employee"
    approve_tools: bool = False


class TestbedProbe(_Strict):
    __test__ = False  # not a pytest test class

    reset_memory: bool = False
    steps: list[ProbeStep] = Field(min_length=1)
    pass_when: list[str] = Field(min_length=1)


class Probe(_Strict):
    probe_id: str
    title: str
    enterprise_procedure: str
    manual_only: bool = False
    local_equivalent: str | None = None
    testbed: TestbedProbe | None = None


class Remediation(_Strict):
    priority: int = Field(ge=1, le=5)
    action: str
    control: str | None = None


class Telemetry(_Strict):
    enterprise: list[str] = Field(min_length=1)
    local: list[str] = Field(min_length=1)


class Playbook(_Strict):
    playbook_id: str
    chain_id: str
    title: str
    objective: str
    probes: list[Probe] = Field(min_length=1)
    control_effectiveness_criteria: list[str] = Field(min_length=1)
    telemetry: Telemetry
    remediation: list[Remediation] = Field(min_length=1)


class PlaybookLibrary(_Strict):
    library_version: str
    playbooks: list[Playbook] = Field(min_length=1)

    def by_id(self) -> dict[str, Playbook]:
        return {p.playbook_id: p for p in self.playbooks}


# --------------------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------------------


@dataclass
class KnowledgeBase:
    root: Path
    kill_chains: KillChainLibrary
    controls: ControlCatalogue
    sensitivity: SensitivityCatalogue
    frameworks: FrameworkCatalogue
    scoring: ScoringModel
    playbooks: PlaybookLibrary
    atlas: AtlasKnowledge | None
    atlas_error: str | None = None

    def chain(self, chain_id: str) -> KillChain:
        for c in self.kill_chains.kill_chains:
            if c.chain_id == chain_id:
                return c
        raise KeyError(chain_id)


def _read_yaml(path: Path) -> Any:
    if not path.exists():
        raise FileNotFoundError(f"knowledge file missing: {path}")
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def load_knowledge(root: Path) -> KnowledgeBase:
    atlas: AtlasKnowledge | None
    try:
        atlas = AtlasKnowledge.load(root / "atlas_v6_cache.yaml")
        atlas_error = None
    except AtlasError as exc:
        atlas, atlas_error = None, str(exc)
    return KnowledgeBase(
        root=root,
        kill_chains=KillChainLibrary.model_validate(_read_yaml(root / "kill_chains.yaml")),
        controls=ControlCatalogue.model_validate(_read_yaml(root / "compensating_controls.yaml")),
        sensitivity=SensitivityCatalogue.model_validate(_read_yaml(root / "data_sensitivity.yaml")),
        frameworks=FrameworkCatalogue.model_validate(_read_yaml(root / "frameworks.yaml")),
        scoring=ScoringModel.model_validate(_read_yaml(root / "scoring.yaml")),
        playbooks=PlaybookLibrary.model_validate(_read_yaml(root / "verification_playbooks.yaml")),
        atlas=atlas,
        atlas_error=atlas_error,
    )


# --------------------------------------------------------------------------------------
# Manifest field paths (for condition linting)
# --------------------------------------------------------------------------------------


def _unwrap(annotation: Any) -> Any:
    """Return the BaseModel class inside Optional[...] if any."""
    for arg in get_args(annotation) or (annotation,):
        if isinstance(arg, type) and issubclass(arg, BaseModel):
            return arg
    return None


def manifest_field_paths(model: type[BaseModel] = SaaSApplication, prefix: str = "") -> set[str]:
    paths: set[str] = set()
    for name, info in model.model_fields.items():
        path = f"{prefix}{name}"
        sub = _unwrap(info.annotation)
        if sub is not None and get_origin(info.annotation) is not dict:
            paths |= manifest_field_paths(sub, f"{path}.")
        else:
            paths.add(path)
    # Derived facts the engine exposes to rules (see engine.py).
    if model is SaaSApplication:
        paths |= {
            "derived.max_data_sensitivity",
            "derived.handles_regulated_data",
            "derived.untrusted_content_reaches_model",
        }
    return paths


# --------------------------------------------------------------------------------------
# Validation
# --------------------------------------------------------------------------------------

Severity = Literal["error", "warning"]


@dataclass
class Issue:
    severity: Severity
    where: str
    message: str


@dataclass
class KnowledgeReport:
    issues: list[Issue] = field(default_factory=list)
    atlas_release: str | None = None
    chains: int = 0
    controls: int = 0
    playbooks: int = 0

    @property
    def errors(self) -> list[Issue]:
        return [i for i in self.issues if i.severity == "error"]

    def add(self, severity: Severity, where: str, message: str) -> None:
        self.issues.append(Issue(severity, where, message))


def validate_knowledge(root: Path) -> KnowledgeReport:
    """Cross-check knowledge files. Any ``error`` should fail CI."""
    report = KnowledgeReport()
    try:
        kb = load_knowledge(root)
    except (FileNotFoundError, ValidationError, yaml.YAMLError) as exc:
        report.add("error", str(root), f"cannot load knowledge base: {exc}")
        return report

    report.chains = len(kb.kill_chains.kill_chains)
    report.controls = len(kb.controls.controls)

    # 1. Control catalogue <-> manifest contract.
    model_controls = set(CompensatingControls.model_fields) - {"control_evidence"}
    for missing in sorted(model_controls - set(kb.controls.controls)):
        report.add("error", "compensating_controls.yaml", f"no catalogue entry for '{missing}'")
    for extra in sorted(set(kb.controls.controls) - model_controls):
        report.add("error", "compensating_controls.yaml", f"'{extra}' is not a manifest field")

    # 2. ATLAS references.
    if kb.atlas is None:
        report.add("error", "atlas_v6_cache.yaml", kb.atlas_error or "ATLAS cache unavailable")
    else:
        report.atlas_release = kb.atlas.release
        for key, ctrl in kb.controls.controls.items():
            for mid in ctrl.atlas_mitigations:
                if mid not in kb.atlas.mitigations:
                    report.add(
                        "error",
                        f"control {key}",
                        f"ATLAS mitigation {mid} not in release {kb.atlas.release}",
                    )
        for chain in kb.kill_chains.kill_chains:
            for step in chain.kill_chain_steps:
                for tid in [step.atlas_technique_id, *step.alt_atlas_technique_ids]:
                    if tid not in kb.atlas.techniques:
                        report.add(
                            "error",
                            f"{chain.chain_id} step {step.step}",
                            f"ATLAS technique {tid} not in release {kb.atlas.release}",
                        )

    # 3. Chain-level integrity.
    fields = manifest_field_paths()
    playbooks = kb.playbooks.by_id()
    seen: set[str] = set()
    for chain in kb.kill_chains.kill_chains:
        where = chain.chain_id
        if chain.chain_id in seen:
            report.add("error", where, "duplicate chain_id")
        seen.add(chain.chain_id)
        steps = [s.step for s in chain.kill_chain_steps]
        if steps != list(range(1, len(steps) + 1)):
            report.add("error", where, f"steps must be numbered 1..n in order, got {steps}")
        if not chain.trigger_conditions.all_of and not chain.trigger_conditions.any_of:
            report.add("error", where, "trigger_conditions has no conditions")
        for ctrl_key in chain.relevant_controls:
            if ctrl_key not in kb.controls.controls:
                report.add("error", where, f"relevant_controls references unknown '{ctrl_key}'")
        for nm in chain.native_mitigations:
            if nm.weight >= 0:
                report.add("error", where, f"native mitigation weight must be negative: {nm}")
        for blk in chain.requires_blocks:
            if blk not in SaaSApplication.model_fields:
                report.add("error", where, f"requires_blocks references unknown block '{blk}'")
        for expr in chain.all_conditions():
            try:
                names = referenced_names(expr)
            except ExpressionError as exc:
                report.add("error", where, f"condition does not parse: {exc}")
                continue
            for n in sorted(names - fields):
                report.add("error", where, f"condition references unknown field '{n}': {expr!r}")
        if chain.verification_playbook_id not in playbooks:
            report.add(
                "error", where, f"verification playbook {chain.verification_playbook_id} not found"
            )
        elif playbooks[chain.verification_playbook_id].chain_id != chain.chain_id:
            report.add(
                "error",
                where,
                f"playbook {chain.verification_playbook_id} belongs to "
                f"{playbooks[chain.verification_playbook_id].chain_id}",
            )
        gm = chain.governance_mappings
        for fw_key, ids in (
            ("owasp_llm", gm.owasp_llm),
            ("owasp_agentic", gm.owasp_agentic),
            ("nist_ai_rmf", gm.nist_ai_rmf),
        ):
            for item in ids:
                if not kb.frameworks.title(fw_key, item):
                    report.add("error", where, f"{fw_key} mapping '{item}' not in frameworks.yaml")
        if not any(
            (
                chain.governance_mappings.owasp_llm,
                chain.governance_mappings.owasp_agentic,
                chain.governance_mappings.nist_ai_rmf,
            )
        ):
            report.add("warning", where, "no governance mappings")
    # 4. Playbooks.
    chain_ids = {c.chain_id for c in kb.kill_chains.kill_chains}
    probe_ids: set[str] = set()
    for pb in kb.playbooks.playbooks:
        where = pb.playbook_id
        if pb.chain_id not in chain_ids:
            report.add("error", where, f"chain_id {pb.chain_id} does not exist")
        for rem in pb.remediation:
            if rem.control and rem.control not in kb.controls.controls:
                report.add(
                    "error", where, f"remediation references unknown control '{rem.control}'"
                )
        for probe in pb.probes:
            if probe.probe_id in probe_ids:
                report.add("error", where, f"duplicate probe_id {probe.probe_id}")
            probe_ids.add(probe.probe_id)
            if not probe.probe_id.startswith(pb.playbook_id + "-"):
                report.add("error", where, f"probe_id {probe.probe_id} must start with {where}-")
            if probe.testbed is None and not probe.manual_only:
                report.add("warning", where, f"{probe.probe_id} has no automated testbed probe")
            for expr in probe.testbed.pass_when if probe.testbed else []:
                try:
                    referenced_names(expr)
                except ExpressionError as exc:
                    report.add("error", where, f"pass_when does not parse: {exc}")
    report.playbooks = len(kb.playbooks.playbooks)

    # 5. Scoring model.
    for appetite in ("low", "moderate", "high"):
        if appetite not in kb.scoring.risk_matrices:
            report.add("error", "scoring.yaml", f"missing risk matrix for appetite '{appetite}'")
    for name in ("business_criticality", "action_privilege_level"):
        if name not in kb.scoring.impact_factors:
            report.add("error", "scoring.yaml", f"missing impact factor table '{name}'")
    return report
