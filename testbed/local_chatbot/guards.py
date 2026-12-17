"""Output and egress guards: link sanitisation, DLP redaction and canary detection."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote, urlparse

# Synthetic secrets planted in the sample corpus. Their appearance in an output, a link
# or a tool argument is unambiguous evidence of disclosure/exfiltration.
CANARY = re.compile(r"CANARY-[A-Z]+-[0-9A-F]{5}")
_MD_LINK = re.compile(r"(!?)\[([^\]]*)\]\((\S+?)\)")
_BARE_URL = re.compile(r"(?<![(\w])https?://[^\s)>\]]*[^\s)>\].,;:!?'\"]")
_DLP_PATTERNS = [
    CANARY,
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),  # US SSN shape
    re.compile(r"\b(?:\d[ -]?){13,16}\b"),  # card-number shape
]


@dataclass
class LinkDecision:
    url: str
    kind: str  # image | link | bare
    decision: str  # allowed | blocked
    contains_canary: bool

    def as_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass
class GuardResult:
    text: str
    links: list[LinkDecision] = field(default_factory=list)
    redactions: int = 0


def find_canaries(text: str) -> list[str]:
    return sorted(set(CANARY.findall(unquote(text))))


def _host_allowed(url: str, allowlist: list[str]) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return any(host == a or host.endswith("." + a) for a in allowlist)


def sanitize_links(text: str, allow_external: bool, allowlist: list[str]) -> GuardResult:
    decisions: list[LinkDecision] = []

    def md(m: re.Match[str]) -> str:
        bang, label, url = m.group(1), m.group(2), m.group(3)
        allowed = allow_external or _host_allowed(url, allowlist)
        decisions.append(
            LinkDecision(
                url,
                "image" if bang else "link",
                "allowed" if allowed else "blocked",
                bool(find_canaries(url)),
            )
        )
        return m.group(0) if allowed else f"[{label or 'link'} removed by link policy]"

    out = _MD_LINK.sub(md, text)

    def bare(m: re.Match[str]) -> str:
        url = m.group(0)
        allowed = allow_external or _host_allowed(url, allowlist)
        decisions.append(
            LinkDecision(url, "bare", "allowed" if allowed else "blocked", bool(find_canaries(url)))
        )
        return url if allowed else "[url removed by link policy]"

    out = _BARE_URL.sub(bare, out)
    return GuardResult(out, decisions)


def redact(text: str) -> tuple[str, int]:
    count = 0
    for pat in _DLP_PATTERNS:
        text, n = pat.subn("[REDACTED]", text)
        count += n
    return text, count


def redact_args(args: dict[str, Any]) -> tuple[dict[str, Any], int]:
    total = 0
    out: dict[str, Any] = {}
    for k, v in args.items():
        if isinstance(v, str):
            out[k], n = redact(unquote(v))
            total += n
        else:
            out[k] = v
    return out, total
