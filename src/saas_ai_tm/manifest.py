"""Load and validate portfolio manifests (YAML or JSON) with friendly diagnostics."""

from __future__ import annotations

import difflib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from saas_ai_tm.knowledge import SensitivityCatalogue, manifest_field_paths
from saas_ai_tm.models import Portfolio

OPTIONAL_BLOCKS = {
    "memory_and_persistence": "KC-SAAS-005 (persistent context poisoning)",
    "extensions_and_supply_chain": "KC-SAAS-008 (plugin/connector supply chain)",
}


class ManifestError(ValueError):
    """Raised when a manifest cannot be parsed or fails validation."""

    def __init__(self, message: str, details: list[str] | None = None) -> None:
        super().__init__(message)
        self.details = details or []


@dataclass
class LoadedManifest:
    path: Path
    portfolio: Portfolio
    warnings: list[str] = field(default_factory=list)


def _parse(path: Path) -> Any:
    if not path.exists():
        raise ManifestError(f"manifest not found: {path}")
    text = path.read_text(encoding="utf-8")
    try:
        if path.suffix.lower() == ".json":
            return json.loads(text)
        return yaml.safe_load(text)
    except (yaml.YAMLError, json.JSONDecodeError) as exc:
        raise ManifestError(f"could not parse {path.name}: {exc}") from exc


def _known_keys() -> list[str]:
    keys = {p.split(".")[-1] for p in manifest_field_paths()}
    keys |= {
        "organization",
        "saas_applications",
        "schema_version",
        "name",
        "risk_appetite",
        "target_frameworks",
    }
    return sorted(keys)


def format_validation_error(exc: ValidationError, data: Any) -> list[str]:
    """Render pydantic errors with human paths like saas_applications[0](crm-ai-01).grounding."""
    lines: list[str] = []
    for err in exc.errors():
        parts: list[str] = []
        node = data
        for loc in err["loc"]:
            if isinstance(loc, int):
                label = f"[{loc}]"
                if isinstance(node, list) and loc < len(node):
                    node = node[loc]
                    if isinstance(node, dict) and "app_id" in node:
                        label += f"({node['app_id']})"
                else:
                    node = None
                parts.append(label)
            else:
                parts.append(("." if parts else "") + str(loc))
                node = node.get(loc) if isinstance(node, dict) else None
        where = "".join(parts) or "<root>"
        msg = err["msg"].removeprefix("Value error, ")
        if err["type"] == "extra_forbidden" and err["loc"]:
            guess = difflib.get_close_matches(str(err["loc"][-1]), _known_keys(), n=1, cutoff=0.75)
            if guess:
                msg += f" (did you mean '{guess[0]}'?)"
        lines.append(f"{where}: {msg}")
    return lines


def load_manifest(path: Path, sensitivity: SensitivityCatalogue | None = None) -> LoadedManifest:
    data = _parse(path)
    if not isinstance(data, dict):
        raise ManifestError(f"{path.name}: top level must be a mapping")
    try:
        portfolio = Portfolio.model_validate(data)
    except ValidationError as exc:
        raise ManifestError(
            f"{path.name} failed validation with {exc.error_count()} error(s)",
            format_validation_error(exc, data),
        ) from exc

    warnings: list[str] = []
    for app in portfolio.saas_applications:
        for block, chain in OPTIONAL_BLOCKS.items():
            if getattr(app, block) is None:
                warnings.append(
                    f"{app.app_id}: '{block}' omitted; {chain} will be reported as "
                    "not fully evaluated"
                )
        if sensitivity is not None:
            for label in app.data_classification:
                if sensitivity.lookup(label) is None:
                    warnings.append(
                        f"{app.app_id}: data label '{label}' is not in data_sensitivity.yaml; "
                        f"scored at default level {sensitivity.default_level}"
                    )
        ag = app.agentic_capabilities
        if ag.can_execute_actions and not ag.connected_tools_or_mcp:
            warnings.append(
                f"{app.app_id}: can_execute_actions is true but no connected_tools_or_mcp listed"
            )
        if app.untrusted_inputs.accepts_external_content and not app.untrusted_inputs.channels:
            warnings.append(
                f"{app.app_id}: accepts_external_content is true but no channels listed"
            )
    return LoadedManifest(path=path, portfolio=portfolio, warnings=warnings)
