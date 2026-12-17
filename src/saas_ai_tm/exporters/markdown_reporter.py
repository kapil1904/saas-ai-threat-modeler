"""Engineering threat model: Markdown (with Mermaid) plus a self-contained HTML view."""

from __future__ import annotations

import html
import re
from pathlib import Path

from jinja2 import Environment, PackageLoader, StrictUndefined
from markdown_it import MarkdownIt

from saas_ai_tm.engine import Assessment, Finding, MitigationCoverage
from saas_ai_tm.exporters.grc_exporter import verification_by_chain
from saas_ai_tm.graph_builder import kill_chain_mermaid, trust_boundary_mermaid
from saas_ai_tm.knowledge import KnowledgeBase
from saas_ai_tm.models import Portfolio
from saas_ai_tm.verify import VerifyReport

_BADGE = {"critical": "🟥 CRITICAL", "high": "🟧 HIGH", "medium": "🟨 MEDIUM", "low": "🟩 LOW"}
_FW = {"owasp_llm": "OWASP LLM", "owasp_agentic": "OWASP Agentic", "nist_ai_rmf": "NIST AI RMF"}
MERMAID_CDN = "https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.min.js"


def _anchor(f: Finding) -> str:
    return re.sub(r"[^a-z0-9-]+", "-", f"{f.app_id}-{f.chain_id}".lower())


def _mitigation_union(f: Finding) -> list[MitigationCoverage]:
    seen: dict[str, MitigationCoverage] = {}
    for s in f.steps:
        for m in s.atlas_mitigations:
            seen.setdefault(m.id, m)
    return [seen[k] for k in sorted(seen)]


def render_markdown(
    assessment: Assessment,
    portfolio: Portfolio,
    kb: KnowledgeBase,
    verification: VerifyReport | None = None,
) -> str:
    env = Environment(
        loader=PackageLoader("saas_ai_tm", "templates"),
        autoescape=False,  # noqa: S701 - Markdown output; HTML view escapes separately
        undefined=StrictUndefined,
        trim_blocks=False,
        lstrip_blocks=False,
        keep_trailing_newline=True,
    )
    template = env.get_template("engineering_threat_model.md.j2")
    by_app: dict[str, list[Finding]] = {a.app_id: [] for a in portfolio.saas_applications}
    for f in assessment.findings:
        by_app.setdefault(f.app_id, []).append(f)
    order = [s.app_id for s in assessment.applications]
    apps = sorted(portfolio.saas_applications, key=lambda a: order.index(a.app_id))
    vprobe = {r.probe_id: r.outcome for r in verification.results} if verification else {}
    text = template.render(
        a=assessment,
        apps=apps,
        findings_by_app=by_app,
        partial=[f for f in assessment.findings if f.partial_evaluation],
        kb=kb,
        scoring=kb.scoring,
        playbooks=kb.playbooks.by_id(),
        verification=verification,
        vresults=verification_by_chain(verification),
        vprobe=vprobe,
        tier_badge=lambda t: _BADGE.get(t or "", str(t)),
        anchor=_anchor,
        yesno=lambda b: "yes" if b else "no",
        trust_diagram=trust_boundary_mermaid,
        chain_diagram=kill_chain_mermaid,
        mitigation_union=_mitigation_union,
        enabled_keys=lambda f: {c.key for c in f.controls_enabled},
        fw_name=lambda k: _FW.get(k, k),
    )
    return re.sub(r"\n{3,}", "\n\n", text)


_HTML_SHELL = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
body{{font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
max-width:1150px;margin:2rem auto;padding:0 1.2rem;color:#111827}}
h1{{border-bottom:3px solid #4338ca;padding-bottom:.3rem}}
h2{{margin-top:2.2rem;border-bottom:1px solid #e5e7eb;padding-bottom:.2rem}}
h3{{margin-top:1.8rem}}
table{{border-collapse:collapse;margin:.8rem 0;font-size:13.5px;width:100%}}
th,td{{border:1px solid #d1d5db;padding:.35rem .5rem;vertical-align:top;text-align:left}}
th{{background:#f3f4f6}} code{{background:#f3f4f6;padding:0 .25rem;border-radius:3px;
font-size:12.5px;word-break:break-word}}
pre.mermaid{{background:#fafafa;border:1px solid #e5e7eb;border-radius:6px;padding:.6rem;
overflow-x:auto}}
.note{{color:#6b7280;font-size:13px}}
</style></head><body>
<p class="note">Diagrams render with Mermaid from a CDN, so they need internet. The text,
tables and scores work offline.</p>
{body}
<script src="{cdn}"></script>
<script>if (window.mermaid) {{
  mermaid.initialize({{startOnLoad:true, securityLevel:'strict'}});
}}</script>
</body></html>
"""


def render_html(markdown_text: str, title: str) -> str:
    md = MarkdownIt("commonmark", {"html": False}).enable("table")
    default_fence = md.renderer.rules.get("fence")  # type: ignore[attr-defined]

    def fence(self, tokens, idx, options, env):  # type: ignore[no-untyped-def]
        token = tokens[idx]
        if token.info.strip() == "mermaid":
            return f'<pre class="mermaid">{html.escape(token.content)}</pre>\n'
        return default_fence(tokens, idx, options, env)

    md.add_render_rule("fence", fence)
    # Allow the explicit anchors we emit (<a id="...">) while keeping raw HTML disabled.
    body = md.render(markdown_text)
    body = re.sub(r"&lt;a id=&quot;([a-z0-9-]+)&quot;&gt;&lt;/a&gt;", r'<a id="\1"></a>', body)
    return _HTML_SHELL.format(title=html.escape(title), body=body, cdn=MERMAID_CDN)


def export(
    assessment: Assessment,
    portfolio: Portfolio,
    kb: KnowledgeBase,
    out_dir: Path,
    verification: VerifyReport | None = None,
) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    text = render_markdown(assessment, portfolio, kb, verification)
    md_path = out_dir / "engineering_threat_model.md"
    md_path.write_text(text, encoding="utf-8")
    html_path = out_dir / "engineering_threat_model.html"
    html_path.write_text(
        render_html(text, f"AI threat model: {assessment.meta.organization}"), encoding="utf-8"
    )
    return [md_path, html_path]
