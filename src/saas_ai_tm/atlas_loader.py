"""MITRE ATLAS v6 sync and offline cache.

Upstream layout (mitre-atlas/atlas-data):

* ``dist/manifest.yaml`` lists every content release and the file implementing each
  ``format-version``.
* ``dist/v6/ATLAS-latest.yaml`` is a *pointer* (its body is just a file name such as
  ``ATLAS-2026.11.yaml``), not the data itself.
* ``dist/v6/ATLAS-<release>.yaml`` holds the actual v6 data with typed ``relationships``.

``sync`` resolves the release through the manifest, downloads the versioned file,
records its SHA-256, and writes a compact cache (``knowledge/atlas_v6_cache.yaml``) that
the engine reads fully offline.
"""

from __future__ import annotations

import hashlib
import os
import ssl
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

DEFAULT_BASE_URL = "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist"
ATLAS_WEB = "https://atlas.mitre.org"
CACHE_FORMAT = 1
SUPPORTED_FORMAT_MAJOR = 6

Fetcher = Callable[[str], bytes]


class AtlasError(RuntimeError):
    """Raised for sync, parse or lookup failures."""


# --------------------------------------------------------------------------------------
# Network
# --------------------------------------------------------------------------------------


def _ssl_context() -> ssl.SSLContext:
    cafile = os.environ.get("SSL_CERT_FILE")
    if cafile and Path(cafile).is_file():
        return ssl.create_default_context(cafile=cafile)
    try:
        import certifi

        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:  # pragma: no cover - certifi is a declared dependency
        return ssl.create_default_context()


def http_fetch(url: str, timeout: float = 60.0) -> bytes:
    if not url.startswith("https://"):
        raise AtlasError(f"refusing non-HTTPS URL: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "saas-ai-threat-modeler"})  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context()) as resp:  # noqa: S310
            data: bytes = resp.read()
            return data
    except OSError as exc:
        raise AtlasError(f"failed to fetch {url}: {exc}") from exc


# --------------------------------------------------------------------------------------
# Manifest resolution
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class ReleaseRef:
    release: str
    release_date: str
    format_version: str
    path: str


def _major(version: str) -> int:
    try:
        return int(str(version).split(".", 1)[0])
    except ValueError:
        return -1


def resolve_release(manifest: list[dict[str, Any]], release: str | None = None) -> ReleaseRef:
    """Pick a v6-format file from the manifest; latest release unless ``release`` given."""
    candidates: list[ReleaseRef] = []
    for entry in manifest:
        for ver in entry.get("versions", []):
            if _major(ver.get("format-version", "")) == SUPPORTED_FORMAT_MAJOR:
                candidates.append(
                    ReleaseRef(
                        release=str(entry["release"]),
                        release_date=str(entry.get("release-date", "")),
                        format_version=str(ver["format-version"]),
                        path=str(ver["path"]),
                    )
                )
    if not candidates:
        raise AtlasError("manifest lists no v6-format ATLAS releases")
    if release:
        for c in candidates:
            if c.release == release:
                return c
        known = ", ".join(sorted({c.release for c in candidates}, reverse=True)[:8])
        raise AtlasError(f"release {release!r} not found in manifest (recent: {known})")
    return max(candidates, key=lambda c: (c.release_date, c.release))


# --------------------------------------------------------------------------------------
# Parsing v6 → compact cache
# --------------------------------------------------------------------------------------


def _first_paragraph(text: str | None, limit: int = 900) -> str:
    if not text:
        return ""
    para = text.strip().split("\n\n", 1)[0].replace("\n", " ").strip()
    return para if len(para) <= limit else para[: limit - 1].rstrip() + "…"


def _iter_relationships(rels: Any) -> list[dict[str, Any]]:
    """v6 groups relationships by source id then by type; flatten defensively."""
    out: list[dict[str, Any]] = []
    if isinstance(rels, dict):
        for by_type in rels.values():
            if isinstance(by_type, dict):
                for items in by_type.values():
                    out.extend(i for i in items if isinstance(i, dict))
            elif isinstance(by_type, list):
                out.extend(i for i in by_type if isinstance(i, dict))
    elif isinstance(rels, list):
        out.extend(i for i in rels if isinstance(i, dict))
    return out


def parse_v6(raw: dict[str, Any]) -> dict[str, Any]:
    fmt = str(raw.get("format-version", ""))
    if _major(fmt) != SUPPORTED_FORMAT_MAJOR:
        raise AtlasError(f"unsupported ATLAS format-version {fmt!r}; expected 6.x")
    for key in ("tactics", "techniques", "mitigations"):
        if not isinstance(raw.get(key), dict):
            raise AtlasError(f"ATLAS data missing '{key}' mapping")

    tactics = {
        tid: {"name": t.get("name", ""), "description": _first_paragraph(t.get("description"))}
        for tid, t in raw["tactics"].items()
    }
    techniques: dict[str, dict[str, Any]] = {
        tid: {
            "name": t.get("name", ""),
            "description": _first_paragraph(t.get("description")),
            "maturity": t.get("maturity"),
            "parent": None,
            "tactics": [],
            "mitigations": [],
            "url": f"{ATLAS_WEB}/techniques/{tid}",
        }
        for tid, t in raw["techniques"].items()
    }
    mitigations: dict[str, dict[str, Any]] = {
        mid: {
            "name": m.get("name", ""),
            "description": _first_paragraph(m.get("description")),
            "categories": list(m.get("categories") or []),
            "lifecycle_phases": list(m.get("lifecycle-phases") or []),
            "techniques": [],
            "url": f"{ATLAS_WEB}/mitigations/{mid}",
        }
        for mid, m in raw["mitigations"].items()
    }

    for rel in _iter_relationships(raw.get("relationships")):
        rtype, src, tgt = rel.get("relationship-type"), rel.get("source"), rel.get("target")
        if rtype == "achieves" and src in techniques and tgt in tactics:
            techniques[src]["tactics"].append(tgt)
        elif rtype == "specializes" and src in techniques:
            techniques[src]["parent"] = tgt
        elif rtype == "mitigates" and src in mitigations and tgt in techniques:
            mitigations[src]["techniques"].append(
                {"id": tgt, "how": _first_paragraph(rel.get("description"), 400)}
            )
            techniques[tgt]["mitigations"].append(src)

    for t in techniques.values():
        t["tactics"] = sorted(set(t["tactics"]))
        t["mitigations"] = sorted(set(t["mitigations"]))
    for m in mitigations.values():
        m["techniques"] = sorted(m["techniques"], key=lambda x: x["id"])

    # Sub-techniques inherit parent tactics when not stated explicitly.
    for t in techniques.values():
        if not t["tactics"] and t["parent"] in techniques:
            t["tactics"] = list(techniques[t["parent"]]["tactics"])

    collection = raw.get("collection") or {}
    return {
        "atlas_version": str(collection.get("version", "")),
        "format_version": fmt,
        "modified_date": str(collection.get("modified-date", "")),
        "tactics": dict(sorted(tactics.items())),
        "techniques": dict(sorted(techniques.items())),
        "mitigations": dict(sorted(mitigations.items())),
    }


# --------------------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------------------


@dataclass
class SyncResult:
    release: str
    format_version: str
    source_url: str
    sha256: str
    technique_count: int
    mitigation_count: int
    cache_path: Path
    changed: bool = True
    notes: list[str] = field(default_factory=list)


def _write_cache(parsed: dict[str, Any], meta: dict[str, Any], cache_path: Path) -> None:
    doc = {"cache_format": CACHE_FORMAT, "source": meta, **parsed}
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = cache_path.with_suffix(cache_path.suffix + ".tmp")
    header = (
        "# MITRE ATLAS v6 offline cache — generated by `saas-ai-tm sync-atlas`. Do not edit.\n"
        "# Source: MITRE ATLAS (https://atlas.mitre.org), (c) The MITRE Corporation,\n"
        "# licensed under Apache-2.0. Descriptions are truncated to the first paragraph.\n"
    )
    with tmp.open("w", encoding="utf-8") as fh:
        fh.write(header)
        yaml.safe_dump(doc, fh, sort_keys=False, allow_unicode=True, width=100)
    tmp.replace(cache_path)


def sync(
    cache_path: Path,
    *,
    release: str | None = None,
    base_url: str = DEFAULT_BASE_URL,
    from_file: Path | None = None,
    fetch: Fetcher = http_fetch,
) -> SyncResult:
    """Fetch (or import) ATLAS v6 data and write the offline cache."""
    if from_file is not None:
        body = from_file.read_bytes()
        ref = None
        source_url = from_file.resolve().as_uri()
    else:
        manifest = yaml.safe_load(fetch(f"{base_url}/manifest.yaml"))
        if not isinstance(manifest, list):
            raise AtlasError("unexpected manifest.yaml structure (expected a list of releases)")
        ref = resolve_release(manifest, release)
        source_url = f"{base_url}/{ref.path}"
        body = fetch(source_url)

    digest = hashlib.sha256(body).hexdigest()
    raw = yaml.safe_load(body)
    if not isinstance(raw, dict):
        raise AtlasError("ATLAS file did not parse to a mapping")
    parsed = parse_v6(raw)

    prior_sha = None
    if cache_path.exists():
        try:
            prior = yaml.safe_load(cache_path.read_text(encoding="utf-8")) or {}
            prior_sha = (prior.get("source") or {}).get("sha256")
        except yaml.YAMLError:
            prior_sha = None

    meta = {
        "release": ref.release if ref else parsed["atlas_version"],
        "release_date": ref.release_date if ref else parsed["modified_date"],
        "format_version": parsed["format_version"],
        "url": source_url,
        "sha256": digest,
        "synced_at": datetime.now(UTC).replace(microsecond=0).isoformat(),
    }
    changed = prior_sha != digest
    if changed:
        _write_cache(parsed, meta, cache_path)
    return SyncResult(
        release=meta["release"],
        format_version=meta["format_version"],
        source_url=source_url,
        sha256=digest,
        technique_count=len(parsed["techniques"]),
        mitigation_count=len(parsed["mitigations"]),
        cache_path=cache_path,
        changed=changed,
    )


class AtlasKnowledge:
    """Read-only view over the offline cache."""

    def __init__(self, data: dict[str, Any]) -> None:
        if data.get("cache_format") != CACHE_FORMAT:
            raise AtlasError(
                f"ATLAS cache format {data.get('cache_format')!r} unsupported; "
                "re-run `saas-ai-tm sync-atlas`"
            )
        self._data = data
        self.source: dict[str, Any] = data.get("source", {})
        self.tactics: dict[str, dict[str, Any]] = data.get("tactics", {})
        self.techniques: dict[str, dict[str, Any]] = data.get("techniques", {})
        self.mitigations: dict[str, dict[str, Any]] = data.get("mitigations", {})

    @classmethod
    def load(cls, cache_path: Path) -> AtlasKnowledge:
        if not cache_path.exists():
            raise AtlasError(
                f"ATLAS cache not found at {cache_path}; run `saas-ai-tm sync-atlas` first"
            )
        data = yaml.safe_load(cache_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise AtlasError(f"ATLAS cache at {cache_path} is not a mapping")
        return cls(data)

    @property
    def release(self) -> str:
        return str(self.source.get("release", "unknown"))

    def technique(self, tid: str) -> dict[str, Any]:
        try:
            return self.techniques[tid]
        except KeyError as exc:
            raise AtlasError(f"unknown ATLAS technique {tid} (release {self.release})") from exc

    def mitigation(self, mid: str) -> dict[str, Any]:
        try:
            return self.mitigations[mid]
        except KeyError as exc:
            raise AtlasError(f"unknown ATLAS mitigation {mid} (release {self.release})") from exc

    def display_name(self, tid: str) -> str:
        """'LLM Prompt Injection: Indirect' for sub-techniques, plain name otherwise."""
        t = self.technique(tid)
        parent = t.get("parent")
        if parent in self.techniques:
            return f"{self.techniques[parent]['name']}: {t['name']}"
        return str(t["name"])

    def tactic_names(self, tid: str) -> list[str]:
        return [
            self.tactics[t]["name"] for t in self.technique(tid)["tactics"] if t in self.tactics
        ]

    def mitigations_for(self, tid: str) -> list[str]:
        ids = set(self.technique(tid)["mitigations"])
        parent = self.techniques[tid].get("parent")
        if parent in self.techniques:
            ids |= set(self.techniques[parent]["mitigations"])
        return sorted(ids)
