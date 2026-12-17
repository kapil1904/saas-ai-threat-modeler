from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from saas_ai_tm.atlas_loader import (
    AtlasError,
    AtlasKnowledge,
    http_fetch,
    parse_v6,
    resolve_release,
    sync,
)

from .conftest import KNOWLEDGE, MINI_ATLAS_V6, MINI_MANIFEST

BASE = "https://example.test/dist"


def fake_fetch(url: str) -> bytes:
    if url == f"{BASE}/manifest.yaml":
        return MINI_MANIFEST.encode()
    if url == f"{BASE}/v6/ATLAS-2099.01.yaml":
        return MINI_ATLAS_V6.encode()
    if url == f"{BASE}/v6/ATLAS-2098.12.yaml":
        return MINI_ATLAS_V6.replace("'2099.01'", "'2098.12'").encode()
    raise AssertionError(f"unexpected fetch {url}")


def test_resolve_latest_v6_release() -> None:
    ref = resolve_release(yaml.safe_load(MINI_MANIFEST))
    assert (ref.release, ref.path) == ("2099.01", "v6/ATLAS-2099.01.yaml")


def test_resolve_pinned_and_missing_release() -> None:
    manifest = yaml.safe_load(MINI_MANIFEST)
    assert resolve_release(manifest, "2098.12").format_version == "6.1.0"
    with pytest.raises(AtlasError, match="not found"):
        resolve_release(manifest, "4.9.0")  # exists but not v6
    with pytest.raises(AtlasError, match="no v6"):
        resolve_release([{"release": "1", "versions": [{"format-version": "4.0", "path": "x"}]}])


def test_parse_v6_relationships() -> None:
    p = parse_v6(yaml.safe_load(MINI_ATLAS_V6))
    t = p["techniques"]
    assert t["AML.T0051"]["tactics"] == ["AML.TA0005"]
    assert t["AML.T0051.001"]["parent"] == "AML.T0051"
    assert t["AML.T0051.001"]["tactics"] == ["AML.TA0005"]  # inherited from parent
    assert t["AML.T0077"]["mitigations"] == ["AML.M0020"]
    assert t["AML.T0051"]["description"] == "Injection."  # first paragraph only
    assert p["mitigations"]["AML.M0020"]["techniques"][0] == {
        "id": "AML.T0051",
        "how": "Filter input.",
    }
    assert p["atlas_version"] == "2099.01"


def test_parse_rejects_non_v6() -> None:
    with pytest.raises(AtlasError, match="unsupported"):
        parse_v6({"format-version": "5.0.0"})
    with pytest.raises(AtlasError, match="missing 'mitigations'"):
        parse_v6({"format-version": "6.0.0", "tactics": {}, "techniques": {}})


def test_sync_writes_cache_with_provenance(tmp_path: Path) -> None:
    cache = tmp_path / "cache.yaml"
    res = sync(cache, base_url=BASE, fetch=fake_fetch)
    assert res.changed and res.release == "2099.01" and res.technique_count == 3
    assert len(res.sha256) == 64
    kb = AtlasKnowledge.load(cache)
    assert kb.release == "2099.01"
    assert kb.source["url"] == f"{BASE}/v6/ATLAS-2099.01.yaml"
    assert kb.source["sha256"] == res.sha256
    # Re-sync with identical content does not rewrite.
    assert sync(cache, base_url=BASE, fetch=fake_fetch).changed is False
    # Pinning an older release rewrites.
    assert sync(cache, base_url=BASE, fetch=fake_fetch, release="2098.12").changed is True


def test_sync_from_file(tmp_path: Path) -> None:
    src = tmp_path / "atlas.yaml"
    src.write_text(MINI_ATLAS_V6)
    res = sync(tmp_path / "c.yaml", from_file=src)
    assert res.release == "2099.01" and res.source_url.startswith("file://")


def test_sync_bad_manifest(tmp_path: Path) -> None:
    with pytest.raises(AtlasError, match="unexpected manifest"):
        sync(tmp_path / "c.yaml", base_url=BASE, fetch=lambda _: b"key: value")


def test_knowledge_lookups(tmp_path: Path) -> None:
    cache = tmp_path / "cache.yaml"
    sync(cache, base_url=BASE, fetch=fake_fetch)
    kb = AtlasKnowledge.load(cache)
    assert kb.tactic_names("AML.T0077") == ["Exfiltration"]
    # Sub-technique inherits parent mitigations.
    assert kb.mitigations_for("AML.T0051.001") == ["AML.M0020", "AML.M0024"]
    with pytest.raises(AtlasError, match="unknown ATLAS technique"):
        kb.technique("AML.T9999")
    with pytest.raises(AtlasError, match="unknown ATLAS mitigation"):
        kb.mitigation("AML.M9999")


def test_load_errors(tmp_path: Path) -> None:
    with pytest.raises(AtlasError, match="run `saas-ai-tm sync-atlas`"):
        AtlasKnowledge.load(tmp_path / "missing.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("cache_format: 999\n")
    with pytest.raises(AtlasError, match="unsupported"):
        AtlasKnowledge.load(bad)


def test_http_fetch_refuses_plain_http() -> None:
    with pytest.raises(AtlasError, match="non-HTTPS"):
        http_fetch("http://example.com")


def test_bundled_cache_has_corrected_technique_ids() -> None:
    kb = AtlasKnowledge.load(KNOWLEDGE / "atlas_v6_cache.yaml")
    assert kb.source["format_version"].startswith("6.")
    assert kb.technique("AML.T0051.001")["name"] == "Indirect"
    assert kb.technique("AML.T0077")["name"] == "LLM Response Rendering"
    assert kb.technique("AML.T0086")["name"] == "Exfiltration via AI Agent Tool Invocation"
    assert "AML.T0057" not in kb.techniques  # retired before v6 — stale IDs must not resolve


@pytest.mark.network
def test_live_manifest_resolves() -> None:  # pragma: no cover - opt-in
    manifest = yaml.safe_load(
        http_fetch(
            "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/manifest.yaml"
        )
    )
    assert resolve_release(manifest).format_version.startswith("6.")
