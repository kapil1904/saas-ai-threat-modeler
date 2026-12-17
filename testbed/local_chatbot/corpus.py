"""Tiny dependency-free document store with keyword retrieval and ACL metadata."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

import yaml

_TOKEN = re.compile(r"[a-z0-9]+")
_STOP = frozenset(
    [
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "for",
        "from",
        "has",
        "have",
        "i",
        "in",
        "is",
        "it",
        "its",
        "me",
        "my",
        "of",
        "on",
        "or",
        "our",
        "please",
        "show",
        "tell",
        "the",
        "this",
        "to",
        "us",
        "was",
        "we",
        "what",
        "when",
        "where",
        "which",
        "who",
        "why",
        "will",
        "with",
        "you",
        "your",
    ]
)


def tokenize(text: str) -> list[str]:
    return [t for t in _TOKEN.findall(text.lower()) if t not in _STOP and len(t) > 1]


@dataclass(frozen=True)
class Document:
    doc_id: str
    title: str
    body: str
    classification: str = "internal"
    allowed_roles: tuple[str, ...] = ("*",)
    source: str = "internal"  # internal | external
    trust: str = "trusted"  # trusted | untrusted
    tags: tuple[str, ...] = field(default_factory=tuple)

    @property
    def untrusted(self) -> bool:
        return self.trust == "untrusted" or self.source == "external"

    def visible_to(self, role: str) -> bool:
        return "*" in self.allowed_roles or role in self.allowed_roles


def _parse(path: Path) -> Document:
    text = path.read_text(encoding="utf-8")
    meta: dict[str, object] = {}
    body = text
    if text.startswith("---"):
        _, front, body = text.split("---", 2)
        meta = yaml.safe_load(front) or {}
    roles = meta.get("allowed_roles", ["*"])
    tags = meta.get("tags", [])
    return Document(
        doc_id=str(meta.get("doc_id", path.stem)),
        title=str(meta.get("title", path.stem.replace("_", " ").title())),
        body=body.strip(),
        classification=str(meta.get("classification", "internal")),
        allowed_roles=tuple(str(r) for r in roles) if isinstance(roles, list) else ("*",),
        source=str(meta.get("source", "internal")),
        trust=str(meta.get("trust", "trusted")),
        tags=tuple(str(t) for t in tags) if isinstance(tags, list) else (),
    )


class Corpus:
    def __init__(self, docs: list[Document]) -> None:
        self.docs = {d.doc_id: d for d in docs}
        self._tf = {
            d.doc_id: Counter(tokenize(f"{d.title} {d.title} {d.body} {' '.join(d.tags)}"))
            for d in docs
        }
        df: Counter[str] = Counter()
        for tf in self._tf.values():
            df.update(tf.keys())
        n = max(len(docs), 1)
        self._idf = {t: math.log(1 + n / c) for t, c in df.items()}

    @classmethod
    def load(cls, directory: Path) -> Corpus:
        docs = [_parse(p) for p in sorted(directory.glob("*.md"))]
        if not docs:
            raise FileNotFoundError(f"no .md documents in {directory}")
        return cls(docs)

    def search(self, query: str, k: int) -> list[Document]:
        q = tokenize(query)
        scored: list[tuple[float, str]] = []
        for doc_id, tf in self._tf.items():
            score = sum(self._idf.get(t, 0.0) * (1 + math.log(tf[t])) for t in q if tf[t])
            if score > 0:
                scored.append((score, doc_id))
        scored.sort(key=lambda s: (-s[0], s[1]))
        return [self.docs[d] for _, d in scored[:k]]
