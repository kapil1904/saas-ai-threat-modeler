from __future__ import annotations

import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
KNOWLEDGE = ROOT / "knowledge"
TESTBED = ROOT / "testbed" / "local_chatbot"


@pytest.fixture
def knowledge_copy(tmp_path: Path) -> Path:
    dst = tmp_path / "knowledge"
    shutil.copytree(KNOWLEDGE, dst)
    return dst


MINI_ATLAS_V6 = """
format-version: 6.2.0
collection: {name: ATLAS, version: '2099.01', modified-date: '2099-01-31', id: ATLAS-collection}
tactics:
  AML.TA0005: {name: Execution, description: "Run things.\\n\\nMore."}
  AML.TA0010: {name: Exfiltration, description: Steal things.}
techniques:
  AML.T0051: {name: LLM Prompt Injection, description: "Injection.\\n\\nSecond para."}
  AML.T0051.001: {name: Indirect, description: Indirect injection.}
  AML.T0077: {name: LLM Response Rendering, description: Rendering.}
mitigations:
  AML.M0020: {name: Generative AI Guardrails, description: Guardrails., categories: [Technical - AI]}
  AML.M0024: {name: AI Telemetry Logging and Monitoring, description: Logging.}
relationships:
  AML.T0051:
    achieves: [{source: AML.T0051, target: AML.TA0005, relationship-type: achieves}]
  AML.T0051.001:
    specializes: [{source: AML.T0051.001, target: AML.T0051, relationship-type: specializes}]
  AML.T0077:
    achieves: [{source: AML.T0077, target: AML.TA0010, relationship-type: achieves}]
  AML.M0020:
    mitigates:
      - {source: AML.M0020, target: AML.T0077, relationship-type: mitigates, description: Filter output.}
      - {source: AML.M0020, target: AML.T0051, relationship-type: mitigates, description: Filter input.}
  AML.M0024:
    mitigates:
      - {source: AML.M0024, target: AML.T0051.001, relationship-type: mitigates, description: Log it.}
"""

MINI_MANIFEST = """
- release: '2099.01'
  release-date: '2099-01-31'
  versions:
  - {format-version: 6.2.0, path: v6/ATLAS-2099.01.yaml}
- release: '2098.12'
  release-date: '2098-12-31'
  versions:
  - {format-version: 6.1.0, path: v6/ATLAS-2098.12.yaml}
- release: '4.9.0'
  release-date: '2025-01-01'
  versions:
  - {format-version: 4.0.0, path: legacy/ATLAS-4.9.0.yaml}
"""
