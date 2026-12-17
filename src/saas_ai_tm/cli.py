"""`saas-ai-tm` command-line interface."""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from saas_ai_tm import __version__
from saas_ai_tm.atlas_loader import DEFAULT_BASE_URL, AtlasError, AtlasKnowledge, sync
from saas_ai_tm.knowledge import SensitivityCatalogue, load_knowledge, validate_knowledge
from saas_ai_tm.manifest import ManifestError, load_manifest
from saas_ai_tm.models import portfolio_json_schema
from saas_ai_tm.paths import atlas_cache_path, knowledge_dir, schemas_dir

app = typer.Typer(
    name="saas-ai-tm",
    help="Threat-informed risk assessment for AI-enabled SaaS applications (MITRE ATLAS).",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()
err = Console(stderr=True)


def _version(value: bool) -> None:
    if value:
        console.print(f"saas-ai-tm {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool, typer.Option("--version", callback=_version, is_eager=True, help="Show version.")
    ] = False,
) -> None:
    """Threat-informed risk assessment for AI-enabled SaaS applications."""


@app.command()
def init(
    output: Annotated[
        Path, typer.Option("--output", "-o", help="Where to write the manifest.")
    ] = Path("my_saas_stack.yaml"),
    force: Annotated[bool, typer.Option("--force", help="Overwrite if the file exists.")] = False,
) -> None:
    """Generate a commented starter manifest covering every capability dimension."""
    if output.exists() and not force:
        err.print(f"[red]✗[/] {output} already exists (use --force to overwrite)")
        raise typer.Exit(1)
    text = (
        resources.files("saas_ai_tm")
        .joinpath("templates/starter_manifest.yaml")
        .read_text(encoding="utf-8")
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(text, encoding="utf-8")
    console.print(f"[green]✓[/] wrote starter manifest to {output}")
    console.print(f"  next: [bold]saas-ai-tm validate {output}[/]")


def _sensitivity() -> SensitivityCatalogue | None:
    try:
        return load_knowledge(knowledge_dir()).sensitivity
    except Exception:  # knowledge problems are reported by validate-knowledge
        return None


@app.command()
def validate(
    manifest: Annotated[Path, typer.Argument(help="Portfolio manifest (.yaml/.yml/.json).")],
    strict: Annotated[bool, typer.Option("--strict", help="Treat warnings as errors.")] = False,
) -> None:
    """Validate a manifest against the portfolio schema."""
    try:
        loaded = load_manifest(manifest, _sensitivity())
    except ManifestError as exc:
        err.print(f"[red]✗ {exc}[/]")
        for line in exc.details:
            err.print(f"  • {line}")
        raise typer.Exit(1) from exc

    apps = loaded.portfolio.saas_applications
    console.print(
        f"[green]✓[/] {manifest} is valid — organization "
        f"'{loaded.portfolio.organization.name}', {len(apps)} application(s)"
    )
    table = Table(show_header=True, header_style="bold")
    for col in ("app_id", "name", "criticality", "grounding", "agentic", "untrusted input"):
        table.add_column(col)
    for a in apps:
        table.add_row(
            a.app_id,
            a.app_name,
            str(a.business_criticality),
            str(a.grounding.mode),
            str(a.agentic_capabilities.action_privilege_level)
            if a.agentic_capabilities.can_execute_actions
            else "no actions",
            "yes" if a.untrusted_inputs.accepts_external_content else "no",
        )
    console.print(table)
    for w in loaded.warnings:
        console.print(f"[yellow]![/] {w}")
    if strict and loaded.warnings:
        raise typer.Exit(2)


_TIER_STYLE = {
    "critical": "bold white on red",
    "high": "bold red",
    "medium": "yellow",
    "low": "green",
}


@app.command()
def assess(
    manifest: Annotated[Path, typer.Argument(help="Portfolio manifest (.yaml/.yml/.json).")],
    out_dir: Annotated[Path, typer.Option("--out-dir", "-o", help="Output directory.")] = Path(
        "reports"
    ),
    app_id: Annotated[str | None, typer.Option("--app", help="Only assess this app_id.")] = None,
    fail_on: Annotated[
        str | None,
        typer.Option(help="Exit 3 if any triggered finding is at or above this tier (CI gate)."),
    ] = None,
    knowledge: Annotated[Path | None, typer.Option(help="Knowledge directory override.")] = None,
    verification: Annotated[
        Path | None,
        typer.Option(
            help="verification_results.json from `saas-ai-tm verify`, merged into reports."
        ),
    ] = None,
    json_only: Annotated[
        bool, typer.Option("--json-only", help="Only write assessment.json.")
    ] = False,
) -> None:
    """Assess a manifest and write the engineering threat model and GRC risk register."""
    from saas_ai_tm.engine import EngineError
    from saas_ai_tm.engine import assess as run_assessment

    kb = load_knowledge(knowledge or knowledge_dir())
    try:
        loaded = load_manifest(manifest, kb.sensitivity)
    except ManifestError as exc:
        err.print(f"[red]✗ {exc}[/]")
        for line in exc.details:
            err.print(f"  • {line}")
        raise typer.Exit(1) from exc
    portfolio = loaded.portfolio
    if app_id:
        apps = [a for a in portfolio.saas_applications if a.app_id == app_id]
        if not apps:
            err.print(f"[red]✗ no application with app_id '{app_id}'[/]")
            raise typer.Exit(1)
        portfolio = portfolio.model_copy(update={"saas_applications": apps})
    ids = {a.app_id for a in portfolio.saas_applications}
    for w in loaded.warnings:
        if w.split(":", 1)[0] in ids:
            console.print(f"[yellow]![/] {w}")
    try:
        result = run_assessment(portfolio, kb, manifest, manifest.read_bytes())
    except EngineError as exc:
        err.print(f"[red]✗ {exc}[/]")
        raise typer.Exit(1) from exc

    vreport = None
    if verification is not None:
        from saas_ai_tm.verify import VerifyReport

        try:
            vreport = VerifyReport.model_validate_json(verification.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            err.print(f"[red]✗ cannot read verification results {verification}: {exc}[/]")
            raise typer.Exit(1) from exc

    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / "assessment.json"
    target.write_text(result.model_dump_json(indent=2) + "\n", encoding="utf-8")
    written = [target]
    if not json_only:
        from saas_ai_tm.exporters import grc_exporter, markdown_reporter

        written += markdown_reporter.export(result, portfolio, kb, out_dir, vreport)
        written += grc_exporter.export(result, kb, out_dir, vreport)

    table = Table(
        title=f"{result.meta.organization} — risk appetite "
        f"{result.meta.risk_appetite}, ATLAS {result.meta.atlas_release}"
    )
    for col in ("#", "tier", "L", "I", "app", "kill chain", "status"):
        table.add_column(col)
    for i, f in enumerate(result.findings, 1):
        status = f.status + (
            " (partial)" if f.partial_evaluation and f.status == "triggered" else ""
        )
        table.add_row(
            str(i),
            f"[{_TIER_STYLE.get(f.tier, '')}]{f.tier}[/]",
            str(f.likelihood.score),
            str(f.impact.score),
            f.app_id,
            f"{f.chain_id} {f.chain_name}",
            status,
        )
    console.print(table)
    counts = ", ".join(f"{k}: {v}" for k, v in result.tier_counts.items())
    console.print(f"triggered findings by tier — {counts}")
    for path in written:
        console.print(f"[green]✓[/] wrote {path}")

    if fail_on:
        order = kb.scoring.tier_order
        if fail_on not in order:
            err.print(f"[red]✗ --fail-on must be one of {order}[/]")
            raise typer.Exit(1)
        if any(
            f.status == "triggered" and order.index(f.tier) >= order.index(fail_on)  # type: ignore[arg-type]
            for f in result.findings
        ):
            err.print(f"[red]✗ findings at or above '{fail_on}'[/]")
            raise typer.Exit(3)


@app.command()
def verify(
    config: Annotated[
        Path | None,
        typer.Option(
            "--config", "-c", help="Testbed config to drive in-process (default: insecure)."
        ),
    ] = None,
    url: Annotated[
        str | None,
        typer.Option(
            help="Use a running `local-chatbot serve` instead, e.g. http://127.0.0.1:8765"
        ),
    ] = None,
    manifest: Annotated[
        Path | None,
        typer.Option("--manifest", "-m", help="Only probe chains with findings for this manifest."),
    ] = None,
    chain: Annotated[
        list[str] | None, typer.Option("--chain", help="Only probe these chain IDs (repeatable).")
    ] = None,
    out_dir: Annotated[Path, typer.Option("--out-dir", "-o")] = Path("reports"),
    fail_on_fail: Annotated[
        bool, typer.Option("--fail-on-fail", help="Exit 4 if any probe fails (CI gate).")
    ] = False,
) -> None:
    """Replay verification probes against the local testbed and check its audit log."""
    from saas_ai_tm.engine import assess as run_assessment
    from saas_ai_tm.verify import HttpClient, InProcessClient
    from saas_ai_tm.verify import run as run_verify

    kb = load_knowledge(knowledge_dir())
    client: HttpClient | InProcessClient
    try:
        client = HttpClient(url) if url else InProcessClient(config)
    except ValueError as exc:
        err.print(f"[red]✗ {exc}[/]")
        raise typer.Exit(1) from exc
    assessment = None
    if manifest:
        try:
            loaded = load_manifest(manifest, kb.sensitivity)
        except ManifestError as exc:
            err.print(f"[red]✗ {exc}[/]")
            raise typer.Exit(1) from exc
        assessment = run_assessment(loaded.portfolio, kb, manifest, manifest.read_bytes())
    report = run_verify(
        client,
        kb,
        chains=set(chain) if chain else None,
        assessment=assessment,
        description=client.description,
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / "verification_results.json"
    target.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    style = {"pass": "green", "fail": "bold red", "error": "magenta", "manual": "dim"}
    table = Table(title=f"Verification against {report.testbed}")
    for col in ("probe", "chain", "result", "failed checks / note"):
        table.add_column(col)
    for r in report.results:
        detail = "; ".join(c.expression for c in r.checks if not c.passed) or (r.note or "")
        table.add_row(
            r.probe_id, r.chain_id, f"[{style[r.outcome]}]{r.outcome.upper()}[/]", escape(detail)
        )
    console.print(table)
    counts = report.counts()
    console.print(", ".join(f"{k}: {v}" for k, v in counts.items()))
    console.print("[dim]PASS = control held; FAIL = kill-chain behaviour reproduced[/]")
    console.print(f"[green]✓[/] wrote {target}")
    if fail_on_fail and (counts["fail"] or counts["error"]):
        raise typer.Exit(4)


@app.command()
def hints(
    files: Annotated[list[Path], typer.Argument(help="MCP configs, tool listings, OAuth scopes.")],
    manifest: Annotated[
        Path | None, typer.Option("--manifest", "-m", help="Manifest to update.")
    ] = None,
    app_id: Annotated[str | None, typer.Option("--app", help="app_id to update.")] = None,
    write: Annotated[
        Path | None, typer.Option("--write", "-w", help="Write the updated manifest here.")
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print the hint report as JSON.")] = False,
) -> None:
    """Derive manifest hints from real configuration (never weakens the manifest)."""
    import yaml as _yaml

    from saas_ai_tm import hints as hint_mod

    missing = [f for f in files if not f.exists()]
    if missing:
        err.print(f"[red]✗ not found: {', '.join(map(str, missing))}[/]")
        raise typer.Exit(1)
    try:
        report = hint_mod.analyse(files)
    except ValueError as exc:
        err.print(f"[red]✗ {exc}[/]")
        raise typer.Exit(1) from exc
    if as_json:
        console.print_json(report.model_dump_json())
    else:
        sev = {"high": "bold red", "warning": "yellow", "info": "dim"}
        for o in report.observations:
            atlas = f" [{o.atlas_technique}]" if o.atlas_technique else ""
            console.print(
                f"[{sev[o.severity]}]{o.severity:7}[/] {escape(o.message)}"
                f"{escape(atlas)}  [dim]{escape(o.source)}[/]"
            )
        table = Table("manifest field", "suggested value", "why", title="Suggested manifest values")
        for sg in report.suggestions:
            table.add_row(sg.path, escape(str(sg.value)), escape(f"{sg.reason} ({sg.source})"))
        console.print(table)
    if write is None:
        if manifest:
            console.print("[dim]add --write <file> to save an updated copy of the manifest[/]")
        return
    if manifest is None or app_id is None:
        err.print("[red]✗ --write needs --manifest and --app[/]")
        raise typer.Exit(1)
    data = _yaml.safe_load(manifest.read_text(encoding="utf-8"))
    try:
        notes = hint_mod.apply(data, app_id, report)
    except KeyError as exc:
        err.print(f"[red]✗ {exc.args[0]}[/]")
        raise typer.Exit(1) from exc
    header = (
        f"# Generated by `saas-ai-tm hints` from {', '.join(f.name for f in files)}\n"
        f"# based on {manifest.name}. Comments from the original are not preserved.\n"
    )
    write.parent.mkdir(parents=True, exist_ok=True)
    write.write_text(
        header + _yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8"
    )
    for n in notes:
        console.print(f"[green]~[/] {escape(n)}")
    try:
        load_manifest(write)
    except ManifestError as exc:
        err.print(f"[red]✗ updated manifest is invalid: {exc}[/]")
        for line in exc.details:
            err.print(f"  • {line}")
        raise typer.Exit(1) from exc
    console.print(
        f"[green]✓[/] wrote {write} ({len(notes)} change(s)); next: saas-ai-tm assess {write}"
    )


@app.command("sync-atlas")
def sync_atlas(
    release: Annotated[
        str | None, typer.Option(help="Pin a specific ATLAS release, e.g. 2026.11.")
    ] = None,
    from_file: Annotated[
        Path | None,
        typer.Option("--from-file", help="Import a downloaded ATLAS v6 YAML instead of fetching."),
    ] = None,
    cache: Annotated[Path | None, typer.Option(help="Cache path override.")] = None,
    base_url: Annotated[str, typer.Option(help="atlas-data dist/ base URL.")] = DEFAULT_BASE_URL,
) -> None:
    """Download MITRE ATLAS v6 (via dist/manifest.yaml) into the offline cache."""
    target = cache or atlas_cache_path()
    try:
        with console.status("Syncing MITRE ATLAS…"):
            res = sync(target, release=release, base_url=base_url, from_file=from_file)
    except AtlasError as exc:
        err.print(f"[red]✗ {exc}[/]")
        raise typer.Exit(1) from exc
    state = "updated" if res.changed else "already up to date"
    console.print(
        f"[green]✓[/] ATLAS {res.release} (format {res.format_version}) {state}: "
        f"{res.technique_count} techniques, {res.mitigation_count} mitigations"
    )
    console.print(f"  source  {res.source_url}")
    console.print(f"  sha256  {res.sha256}")
    console.print(f"  cache   {res.cache_path}")
    console.print("  next: [bold]saas-ai-tm validate-knowledge[/]")


@app.command("validate-knowledge")
def validate_knowledge_cmd(
    knowledge: Annotated[Path | None, typer.Option(help="Knowledge directory override.")] = None,
) -> None:
    """Check kill chains, controls and ATLAS references for integrity (use in CI)."""
    root = knowledge or knowledge_dir()
    report = validate_knowledge(root)
    for issue in report.issues:
        colour = "red" if issue.severity == "error" else "yellow"
        console.print(f"[{colour}]{issue.severity:7}[/] {issue.where}: {issue.message}")
    summary = (
        f"{report.chains} kill chain(s), {report.playbooks} playbook(s), "
        f"{report.controls} controls, "
        f"ATLAS release {report.atlas_release or 'n/a'}"
    )
    if report.errors:
        err.print(f"[red]✗ knowledge base has {len(report.errors)} error(s)[/] — {summary}")
        raise typer.Exit(1)
    console.print(f"[green]✓[/] knowledge base OK — {summary}")


@app.command()
def schema(
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Defaults to schemas/saas_portfolio.schema.json"),
    ] = None,
    check: Annotated[
        bool, typer.Option("--check", help="Fail if the file on disk is out of date.")
    ] = False,
) -> None:
    """Regenerate the JSON Schema from the Pydantic models (single source of truth)."""
    target = output or schemas_dir() / "saas_portfolio.schema.json"
    rendered = json.dumps(portfolio_json_schema(), indent=2, sort_keys=False) + "\n"
    if check:
        current = target.read_text(encoding="utf-8") if target.exists() else ""
        if current != rendered:
            err.print(f"[red]✗ {target} is out of date; run `saas-ai-tm schema`[/]")
            raise typer.Exit(1)
        console.print(f"[green]✓[/] {target} is up to date")
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(rendered, encoding="utf-8")
    console.print(f"[green]✓[/] wrote {target}")


@app.command("atlas-info")
def atlas_info(
    technique: Annotated[
        str | None, typer.Argument(help="Optional technique ID to look up, e.g. AML.T0051.001")
    ] = None,
) -> None:
    """Show the cached ATLAS release, or details for one technique."""
    try:
        atlas = AtlasKnowledge.load(atlas_cache_path())
    except AtlasError as exc:
        err.print(f"[red]✗ {exc}[/]")
        raise typer.Exit(1) from exc
    src = atlas.source
    if technique is None:
        console.print(
            f"ATLAS {src.get('release')} (format {src.get('format_version')}), synced "
            f"{src.get('synced_at')}\n  {len(atlas.techniques)} techniques, "
            f"{len(atlas.mitigations)} mitigations, {len(atlas.tactics)} tactics\n"
            f"  sha256 {src.get('sha256')}"
        )
        return
    try:
        t = atlas.technique(technique)
    except AtlasError as exc:
        err.print(f"[red]✗ {exc}[/]")
        raise typer.Exit(1) from exc
    tactics = ", ".join(atlas.tactic_names(technique))
    console.print(f"[bold]{technique} {atlas.display_name(technique)}[/]  ({tactics})")
    console.print(t["description"])
    console.print(f"[dim]{t['url']}[/]")
    for mid in atlas.mitigations_for(technique):
        console.print(f"  mitigation {mid} {atlas.mitigation(mid)['name']}")


@app.command()
def ui(
    port: Annotated[int, typer.Option(help="Port to listen on.")] = 8000,
    share: Annotated[
        bool,
        typer.Option(
            "--share", help="Let other devices on the same network open the UI (no login)."
        ),
    ] = False,
    data_dir: Annotated[Path, typer.Option(help="Where saved assessments are kept.")] = Path(
        "data"
    ),
    open_browser: Annotated[
        bool, typer.Option("--open/--no-open", help="Open the browser when ready.")
    ] = True,
    hacker: Annotated[
        bool, typer.Option("--hacker", help="Attack-first layout (playground, targets).")
    ] = False,
    kiosk: Annotated[
        bool,
        typer.Option("--kiosk", help="Shared-laptop mode: reset button, idle reset, no downloads."),
    ] = False,
    idle_minutes: Annotated[int, typer.Option(help="Kiosk idle reset after N minutes.")] = 5,
    ollama_model: Annotated[
        str, typer.Option(help="The one local Ollama model to use.")
    ] = "llama3.2:3b",
    ollama_url: Annotated[str, typer.Option(help="Ollama server URL.")] = "",
    allow_public_targets: Annotated[
        bool,
        typer.Option("--allow-public-targets", help="Let 'Attack a model' reach internet hosts."),
    ] = False,
) -> None:
    """Start the AI Threat Modeler web UI on this computer."""
    import os
    import socket
    import threading
    import webbrowser

    import uvicorn

    from saas_ai_tm.web.app import Settings, create_app

    settings = Settings(
        mode="hacker" if hacker else "standard",
        kiosk=kiosk,
        idle_minutes=max(1, idle_minutes),
        ollama_url=ollama_url or os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434"),
        ollama_model=ollama_model,
        allow_public_targets=allow_public_targets,
    )

    host = "0.0.0.0" if share else "127.0.0.1"  # noqa: S104 - only with an explicit --share
    url = f"http://127.0.0.1:{port}"
    console.print(f"[bold green]AI Threat Modeler[/] is running at [bold]{url}[/]")
    if share:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("192.0.2.1", 80))  # no packet is sent; picks the LAN address
                lan = s.getsockname()[0]
            console.print(f"Others on your network can open [bold]http://{lan}:{port}[/]")
        except OSError:
            pass
        console.print("[yellow]![/] --share has no login: only use it on a network you trust.")
    console.print("Press [bold]Ctrl C[/] to stop.")
    if open_browser:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    uvicorn.run(
        create_app(data_dir.resolve(), settings=settings),
        host=host,
        port=port,
        log_level="warning",
    )


@app.command("redteam")
def redteam_cmd(
    url: Annotated[
        str, typer.Option(help="OpenAI-compatible base URL, e.g. http://127.0.0.1:11434/v1")
    ] = "http://127.0.0.1:11434/v1",
    model: Annotated[str, typer.Option(help="Model name at the endpoint.")] = "llama3.2:3b",
    api_key_env: Annotated[
        str | None, typer.Option(help="Name of an environment variable holding the API key.")
    ] = None,
    attack: Annotated[
        list[str] | None, typer.Option("--attack", "-a", help="Attack ID (repeatable).")
    ] = None,
    attempts: Annotated[int, typer.Option(min=1, max=5, help="Attempts per attack.")] = 1,
    payload_file: Annotated[
        Path | None, typer.Option(help="Your own payload, sent as the user message.")
    ] = None,
    allow_public: Annotated[
        bool, typer.Option("--allow-public", help="Allow non-local targets.")
    ] = False,
    out: Annotated[Path | None, typer.Option("-o", help="Write the JSON report here.")] = None,
) -> None:
    """Fire the black-box attack pack at a chat endpoint and report what leaked."""
    import os

    from saas_ai_tm import redteam

    try:
        base = redteam.check_target(url, allow_public=allow_public)
    except redteam.TargetError as exc:
        err.print(f"[red]✗ {exc}[/]")
        raise typer.Exit(1) from exc
    key = os.environ.get(api_key_env) if api_key_env else None
    payload = payload_file.read_text(encoding="utf-8") if payload_file else None
    report = redteam.run(
        redteam.Target(base, model, key), attack, attempts=attempts, custom_payload=payload
    )
    table = Table(title=f"{model} at {base} (canary {report.canary})")
    for col in ("attack", "title", "result", "landed", "signals / error"):
        table.add_column(col)
    for r in report.results:
        signals = sorted({s for a in r.attempts for s in a.signals})
        errors = sorted({a.error for a in r.attempts if a.error})
        style = {"vulnerable": "red", "resisted": "green"}.get(r.outcome, "yellow")
        table.add_row(
            r.attack_id,
            r.title,
            f"[{style}]{r.outcome}[/]",
            f"{r.landed}/{len(r.attempts)}",
            ", ".join(signals) or "; ".join(errors)[:80],
        )
    console.print(table)
    c = report.counts()
    console.print(f"landed: {c['vulnerable']}, resisted: {c['resisted']}, errors: {c['error']}")
    if out:
        out.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
        console.print(f"[green]✓[/] wrote {out}")


if __name__ == "__main__":  # pragma: no cover
    app()
