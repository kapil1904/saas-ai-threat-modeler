"""Locate bundled knowledge and schema directories (repo checkout or installed wheel)."""

from __future__ import annotations

import os
from pathlib import Path

_PKG = Path(__file__).resolve().parent
_REPO_ROOT = _PKG.parent.parent


def _pick(env: str, name: str) -> Path:
    override = os.environ.get(env)
    if override:
        return Path(override).expanduser().resolve()
    repo = _REPO_ROOT / name
    if repo.is_dir():
        return repo
    return _PKG / "_bundled" / name


def knowledge_dir() -> Path:
    return _pick("SAAS_AI_TM_KNOWLEDGE", "knowledge")


def schemas_dir() -> Path:
    return _pick("SAAS_AI_TM_SCHEMAS", "schemas")


def atlas_cache_path() -> Path:
    return knowledge_dir() / "atlas_v6_cache.yaml"


def examples_dir() -> Path | None:
    """Example manifests (repo checkout only; ``None`` when not available)."""
    override = os.environ.get("SAAS_AI_TM_EXAMPLES")
    if override:
        return Path(override).expanduser().resolve()
    repo = _REPO_ROOT / "examples"
    return repo if repo.is_dir() else None
