"""Pydantic v2 data contracts for the SaaS AI threat-informed risk engine.

The input contract (``Portfolio``) is the single source of truth: the JSON Schema in
``schemas/saas_portfolio.schema.json`` is generated from it (``saas-ai-tm schema``).

Design notes
------------
* The five capability dimensions from the v0.1 spec are required on every application.
* The extended blocks (``memory_and_persistence``, ``extensions_and_supply_chain``,
  ``compensating_controls``) are optional. When a block is omitted the engine treats
  the related facts as *unknown* rather than *safe*, and reports which kill chains could
  not be fully evaluated.
* Every model forbids unknown keys so typos surface as validation errors instead of
  silently weakening an assessment.
"""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SCHEMA_VERSION = "0.1.0"

_SLUG = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True, use_enum_values=True)


# --------------------------------------------------------------------------------------
# Enumerations
# --------------------------------------------------------------------------------------


class RiskAppetite(StrEnum):
    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"


class Framework(StrEnum):
    MITRE_ATLAS = "MITRE_ATLAS"
    OWASP_LLM = "OWASP_LLM"
    OWASP_AGENTIC = "OWASP_AGENTIC"
    NIST_AI_RMF = "NIST_AI_RMF"


class BusinessCriticality(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class DeploymentType(StrEnum):
    SAAS = "saas"
    SELF_HOSTED = "self_hosted"
    LOCAL = "local"


class GroundingMode(StrEnum):
    NONE = "none"
    CURRENT_RECORD_ONLY = "current_record_only"
    CROSS_RECORD_RAG = "cross_record_rag"
    ENTERPRISE_WIDE_CONNECTORS = "enterprise_wide_connectors"


class ActionPrivilege(StrEnum):
    READ_ONLY = "read_only"
    WRITE_INTERNAL = "write_internal"
    WRITE_AND_EXTERNAL_COMMS = "write_and_external_comms"
    ADMIN = "admin"


class AgentIdentityModel(StrEnum):
    """How the AI feature authenticates to downstream tools and connectors."""

    NOT_APPLICABLE = "not_applicable"
    PER_USER_DELEGATED = "per_user_delegated"
    SHARED_SERVICE_ACCOUNT = "shared_service_account"
    UNKNOWN = "unknown"


class CustomInstructionsEditableBy(StrEnum):
    NOBODY = "nobody"
    ADMINS_ONLY = "admins_only"
    ANY_USER = "any_user"


class VettingProcess(StrEnum):
    NONE = "none"
    AD_HOC = "ad_hoc"
    FORMAL_REVIEW = "formal_review"


# --------------------------------------------------------------------------------------
# Capability dimensions (spec section 3.1) — required
# --------------------------------------------------------------------------------------


class Grounding(_Strict):
    """Dimension 1: data grounding & context scope."""

    mode: GroundingMode
    connected_sources: list[str] = Field(default_factory=list)
    indexes_historical_unlabelled_data: bool = False
    web_browsing_or_live_url_fetch: bool = Field(
        default=False,
        description="The AI can fetch arbitrary web pages or URLs at answer time.",
    )


class UntrustedInputs(_Strict):
    """Dimension 2: untrusted input ingestion."""

    accepts_external_content: bool
    channels: list[str] = Field(default_factory=list)
    auto_summarization_or_background_indexing: bool = False
    multimodal_inputs: bool = Field(
        default=False, description="Images, audio, PDFs or other non-text inputs are processed."
    )


class AccessControl(_Strict):
    """Dimension 3: permission & isolation model."""

    enforces_user_level_rbac_at_retrieval: bool
    known_oversharing_or_flat_permissions: bool
    sensitivity_labels_enforced_on_output: bool
    external_or_guest_users_can_query: bool = False


class AgenticCapabilities(_Strict):
    """Dimension 4: action & tool execution (agentic surface)."""

    can_execute_actions: bool
    action_privilege_level: ActionPrivilege = ActionPrivilege.READ_ONLY
    connected_tools_or_mcp: list[str] = Field(default_factory=list)
    human_in_the_loop_required: bool = True
    agent_identity_model: AgentIdentityModel = AgentIdentityModel.UNKNOWN
    oauth_scopes: list[str] = Field(
        default_factory=list,
        description="OAuth scopes or API permissions granted to the AI feature or its connectors.",
    )

    @model_validator(mode="after")
    def _consistency(self) -> AgenticCapabilities:
        if (
            not self.can_execute_actions
            and self.action_privilege_level != ActionPrivilege.READ_ONLY
        ):
            raise ValueError(
                "action_privilege_level must be 'read_only' when can_execute_actions is false"
            )
        return self


class GovernanceAndTelemetry(_Strict):
    """Dimension 5: vendor governance & telemetry."""

    zero_data_retention_enforced: bool
    model_training_opt_out_verified: bool
    renders_external_markdown_or_links: bool
    dlp_on_prompts_and_outputs: bool
    siem_audit_log_integration: bool
    ai_interaction_logging: bool = Field(
        default=False,
        description="Prompts and responses are logged somewhere you can query "
        "(a SIEM, vendor audit log, or a local JSONL file).",
    )
    retrieval_and_tool_call_logging: bool = Field(
        default=False,
        description="Retrieved document IDs and tool/action invocations are logged.",
    )
    subprocessors_and_model_providers_disclosed: bool = False


# --------------------------------------------------------------------------------------
# Extended blocks — optional (unknown when omitted)
# --------------------------------------------------------------------------------------


class MemoryAndPersistence(_Strict):
    """Persistent memory, custom instructions and write-back into knowledge stores."""

    persistent_memory_enabled: bool
    memory_shared_across_users: bool = False
    custom_instructions_editable_by: CustomInstructionsEditableBy = (
        CustomInstructionsEditableBy.ADMINS_ONLY
    )
    ai_outputs_written_back_to_indexed_sources: bool = False


class ExtensionsAndSupplyChain(_Strict):
    """Third-party plugins, connectors and MCP servers."""

    third_party_connectors_or_mcp_in_use: bool
    users_can_install_connectors: bool = False
    connector_vetting_process: VettingProcess = VettingProcess.NONE
    connector_versions_pinned: bool = False
    connector_inventory_maintained: bool = False


class CompensatingControls(_Strict):
    """Explicitly enabled compensating controls.

    Each control is mapped to one or more MITRE ATLAS mitigations in
    ``knowledge/compensating_controls.yaml``. Only controls set to ``true`` reduce
    likelihood, and only for kill chains whose rule lists the control.
    """

    output_link_and_image_sanitization: bool = False
    generative_ai_guardrails: bool = False
    restrict_tool_invocation_on_untrusted_data: bool = False
    tool_allowlisting_and_least_privilege: bool = False
    input_output_validation_for_agent_components: bool = False
    per_user_delegated_tool_access: bool = False
    memory_hardening: bool = False
    agent_component_segmentation: bool = False
    rag_source_provenance_and_integrity: bool = False
    connector_artifact_verification: bool = False
    ai_bill_of_materials: bool = False
    ai_telemetry_monitoring: bool = False
    agent_scope_drift_detection: bool = False
    ai_red_team_exercises: bool = False
    user_awareness_training: bool = False
    control_evidence: dict[str, str] = Field(
        default_factory=dict,
        description="Optional free-text evidence per control key, carried into the risk register.",
    )

    @model_validator(mode="after")
    def _evidence_keys(self) -> CompensatingControls:
        known = set(type(self).model_fields) - {"control_evidence"}
        unknown = sorted(set(self.control_evidence) - known)
        if unknown:
            raise ValueError(f"control_evidence has unknown control keys: {unknown}")
        return self

    def enabled(self) -> list[str]:
        return sorted(
            name
            for name in type(self).model_fields
            if name != "control_evidence" and getattr(self, name) is True
        )


# --------------------------------------------------------------------------------------
# Application & portfolio
# --------------------------------------------------------------------------------------


class SaaSApplication(_Strict):
    app_id: Annotated[str, Field(description="Stable slug, e.g. 'crm-ai-01'.")]
    app_name: str
    vendor: str
    deployment_type: DeploymentType = DeploymentType.SAAS
    business_criticality: BusinessCriticality
    data_classification: list[str] = Field(
        min_length=1,
        description="Data labels processed by the AI feature. Known labels and aliases are "
        "defined in knowledge/data_sensitivity.yaml; unknown labels raise a warning.",
    )
    notes: str | None = None

    grounding: Grounding
    untrusted_inputs: UntrustedInputs
    access_control: AccessControl
    agentic_capabilities: AgenticCapabilities
    governance_and_telemetry: GovernanceAndTelemetry

    memory_and_persistence: MemoryAndPersistence | None = None
    extensions_and_supply_chain: ExtensionsAndSupplyChain | None = None
    compensating_controls: CompensatingControls = Field(default_factory=CompensatingControls)

    @field_validator("app_id")
    @classmethod
    def _slug(cls, v: str) -> str:
        if not _SLUG.match(v):
            raise ValueError(
                "app_id must be 2-64 chars of lowercase letters, digits, '.', '_' or '-'"
            )
        return v

    @field_validator("data_classification")
    @classmethod
    def _dedupe_labels(cls, v: list[str]) -> list[str]:
        seen: list[str] = []
        for label in v:
            if label not in seen:
                seen.append(label)
        return seen


class Organization(_Strict):
    name: str
    risk_appetite: RiskAppetite = RiskAppetite.MODERATE
    target_frameworks: list[Framework] = Field(
        default_factory=lambda: [
            Framework.MITRE_ATLAS,
            Framework.OWASP_LLM,
            Framework.OWASP_AGENTIC,
            Framework.NIST_AI_RMF,
        ]
    )

    @field_validator("target_frameworks", mode="before")
    @classmethod
    def _friendly_framework_error(cls, v: Any) -> Any:
        if isinstance(v, list) and "ISO_42001" in v:
            raise ValueError(
                "ISO_42001 mappings are out of scope for v0.1; remove it from target_frameworks"
            )
        return v


class Portfolio(_Strict):
    """Top-level manifest: one organization and one or more AI-enabled applications."""

    schema_version: str = SCHEMA_VERSION
    organization: Organization
    saas_applications: list[SaaSApplication] = Field(min_length=1)

    @model_validator(mode="after")
    def _unique_ids(self) -> Portfolio:
        ids = [a.app_id for a in self.saas_applications]
        dupes = sorted({i for i in ids if ids.count(i) > 1})
        if dupes:
            raise ValueError(f"duplicate app_id values: {dupes}")
        return self


def portfolio_json_schema() -> dict[str, Any]:
    schema = Portfolio.model_json_schema(mode="validation")
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["$id"] = "https://saas-ai-threat-modeler.local/schemas/saas_portfolio.schema.json"
    schema["title"] = "SaaS AI Portfolio Manifest"
    return schema
