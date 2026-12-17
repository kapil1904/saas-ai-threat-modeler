"""AI Threat Modeler web UI (FastAPI, server-rendered, works fully offline)."""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlparse

from fastapi import FastAPI, Form, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException

from saas_ai_tm import __version__, redteam
from saas_ai_tm.engine import EngineError
from saas_ai_tm.exporters.markdown_reporter import _mitigation_union
from saas_ai_tm.graph_builder import (
    chain_definition_mermaid,
    kill_chain_mermaid,
    trust_boundary_mermaid,
)
from saas_ai_tm.knowledge import KnowledgeBase, load_knowledge
from saas_ai_tm.paths import knowledge_dir
from saas_ai_tm.web import lab, practice, service

HERE = Path(__file__).resolve().parent
APP_NAME = "AI Threat Modeler"

_FW_NAMES = {
    "owasp_llm": "OWASP Top 10 for LLM Applications (2026)",
    "owasp_agentic": "OWASP Top 10 for Agentic Applications",
    "nist_ai_rmf": "NIST AI RMF",
}
_DIMENSIONS = (
    ("grounding", "Data grounding"),
    ("untrusted_inputs", "Untrusted inputs"),
    ("access_control", "Access control"),
    ("agentic_capabilities", "Actions and tools"),
    ("governance_and_telemetry", "Vendor governance and logging"),
    ("memory_and_persistence", "Memory"),
    ("extensions_and_supply_chain", "Plugins and connectors"),
)


def humanize(name: str) -> str:
    text = name.replace("_", " ").strip()
    for word, repl in (
        ("rbac", "RBAC"),
        ("dlp", "DLP"),
        ("siem", "SIEM"),
        ("mcp", "MCP"),
        ("oauth", "OAuth"),
        ("ai ", "AI "),
        ("url", "URL"),
        ("rag", "RAG"),
    ):
        text = text.replace(word, repl)
    return text[:1].upper() + text[1:]


def show_value(value: Any) -> str:
    if value is True:
        return "Yes"
    if value is False:
        return "No"
    if value is None or value == [] or value == {}:
        return "—"
    if isinstance(value, list):
        return ", ".join(str(v) for v in value)
    return humanize(str(value)) if isinstance(value, str) and "_" in value else str(value)


@dataclass
class Settings:
    """How the UI runs. ``mode="hacker"`` puts attacks first; ``kiosk`` is for a shared laptop."""

    mode: str = "standard"  # standard | hacker
    kiosk: bool = False
    idle_minutes: int = 5
    ollama_url: str = "http://127.0.0.1:11434"
    ollama_model: str = redteam.DEFAULT_MODEL
    allow_public_targets: bool = False


class _ModelStatus:
    """Cached Ollama health so every page can show it without slowing down."""

    def __init__(self, url: str, model: str) -> None:
        self.url, self.model = url, model
        self._checked = 0.0
        self._state: tuple[bool, str] = (False, "not checked")

    def get(self) -> tuple[bool, str]:
        now = time.monotonic()
        if now - self._checked > 15:
            self._checked = now
            from local_chatbot.backends import OllamaBackend, OllamaError

            try:
                models = OllamaBackend(self.url, self.model).health()
                wanted = self.model if ":" in self.model else f"{self.model}:latest"
                if wanted in models or self.model in models:
                    self._state = (True, f"{self.model} ready")
                else:
                    self._state = (False, f"run: ollama pull {self.model}")
            except OllamaError:
                self._state = (False, "Ollama is not running")
        return self._state


def create_app(
    data_dir: Path, knowledge: Path | None = None, settings: Settings | None = None
) -> FastAPI:
    cfg = settings or Settings()
    kb: KnowledgeBase = load_knowledge(knowledge or knowledge_dir())
    model_status = _ModelStatus(cfg.ollama_url, cfg.ollama_model)
    store = service.RunStore(data_dir)
    app = FastAPI(title=APP_NAME, version=__version__, docs_url=None, redoc_url=None)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    templates = Jinja2Templates(directory=HERE / "templates")
    templates.env.filters["humanize"] = humanize
    templates.env.globals.update(
        app_name=APP_NAME,
        version=__version__,
        atlas_release=kb.atlas.release if kb.atlas else "n/a",
        humanize=humanize,
        show=show_value,
        fw_names=_FW_NAMES,
        dimensions=_DIMENSIONS,
        verdict=service.chain_verdict,
        cfg=cfg,
        hacker=cfg.mode == "hacker",
        kiosk=cfg.kiosk,
        model_status=model_status.get,
    )

    def page(request: Request, name: str, status_code: int = 200, **ctx: Any) -> HTMLResponse:
        return templates.TemplateResponse(request, name, ctx, status_code=status_code)

    @app.middleware("http")
    async def same_origin_posts(request: Request, call_next: Any) -> Response:
        """Refuse form posts from other websites (the UI has no login)."""
        if request.method == "POST":
            origin = request.headers.get("origin") or request.headers.get("referer")
            if origin and urlparse(origin).netloc != request.headers.get("host"):
                return HTMLResponse("Cross-site request refused.", status_code=403)
        response: Response = await call_next(request)
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        return response

    @app.exception_handler(StarletteHTTPException)
    async def not_found(request: Request, exc: StarletteHTTPException) -> HTMLResponse:
        return page(
            request,
            "error.html",
            status_code=exc.status_code,
            title="Not found" if exc.status_code == 404 else "Error",
            message=str(exc.detail),
        )

    def missing(what: str) -> StarletteHTTPException:
        return StarletteHTTPException(404, f"{what} was not found.")

    # ----------------------------------------------------------------------------------
    # Home and scenarios
    # ----------------------------------------------------------------------------------

    @app.get("/", response_class=HTMLResponse)
    def home(request: Request) -> HTMLResponse:
        if cfg.mode == "hacker":
            return page(request, "hacker_home.html", chains=kb.kill_chains.kill_chains)
        return page(
            request,
            "home.html",
            scenarios=service.SCENARIOS,
            runs=store.list()[:6],
            chains=kb.kill_chains.kill_chains,
        )

    @app.get("/scenarios", response_class=HTMLResponse)
    def scenarios(request: Request) -> HTMLResponse:
        return page(
            request,
            "home.html",
            scenarios=service.SCENARIOS,
            runs=store.list()[:6],
            chains=kb.kill_chains.kill_chains,
        )

    @app.get("/scenarios/{scenario_id}", response_class=HTMLResponse)
    def scenario_page(request: Request, scenario_id: str) -> HTMLResponse:
        try:
            s = service.scenario(scenario_id)
            portfolio = service.scenario_preview(s, kb)
        except (KeyError, FileNotFoundError) as exc:
            raise missing("That scenario") from exc
        past = [r for r in store.list() if r.scenario_id == scenario_id][:5]
        return page(request, "scenario.html", s=s, portfolio=portfolio, past=past)

    @app.post("/scenarios/{scenario_id}/run")
    def run_scenario(request: Request, scenario_id: str) -> Response:
        try:
            s = service.scenario(scenario_id)
        except KeyError as exc:
            raise missing("That scenario") from exc
        try:
            run_id = store.create(s, kb)
        except (EngineError, FileNotFoundError, ValueError) as exc:
            return page(
                request, "error.html", status_code=500, title="Assessment failed", message=str(exc)
            )
        return RedirectResponse(f"/runs/{run_id}", status_code=303)

    # ----------------------------------------------------------------------------------
    # Runs
    # ----------------------------------------------------------------------------------

    @app.get("/runs", response_class=HTMLResponse)
    def runs(request: Request) -> HTMLResponse:
        return page(request, "runs.html", runs=store.list())

    @app.post("/runs/{run_id}/delete")
    def delete_run(run_id: str) -> Response:
        if cfg.kiosk:
            raise StarletteHTTPException(403, "Deleting is switched off in kiosk mode.")
        try:
            store.delete(run_id)
        except KeyError as exc:
            raise missing("That assessment") from exc
        return RedirectResponse("/runs", status_code=303)

    def load_run(run_id: str) -> service.Run:
        try:
            return store.load(run_id, kb)
        except (KeyError, FileNotFoundError, ValueError) as exc:
            raise missing("That assessment") from exc

    @app.get("/runs/{run_id}", response_class=HTMLResponse)
    def run_page(request: Request, run_id: str) -> HTMLResponse:
        run = load_run(run_id)
        a = run.assessment
        by_app = {s.app_id: [f for f in a.findings if f.app_id == s.app_id] for s in a.applications}
        diagrams = {app_id: trust_boundary_mermaid(fs) for app_id, fs in by_app.items()}
        apps = {x.app_id: x for x in run.portfolio.saas_applications}
        files = [
            (name, label)
            for name, (label, _) in service.DOWNLOADS.items()
            if (run.path / name).is_file()
        ]
        return page(
            request,
            "run.html",
            run=run,
            a=a,
            heat=service.heatmap(a, kb),
            by_app=by_app,
            apps=apps,
            diagrams=diagrams,
            probes=service.probe_outcomes(run.verification),
            files=files,
            gaps=[f for f in a.findings if f.partial_evaluation or f.status == "indeterminate"],
        )

    @app.get("/runs/{run_id}/findings/{app_id}/{chain_id}", response_class=HTMLResponse)
    def finding_page(request: Request, run_id: str, app_id: str, chain_id: str) -> HTMLResponse:
        run = load_run(run_id)
        f = run.finding(app_id, chain_id)
        if f is None:
            raise missing("That finding")
        playbook = kb.playbooks.by_id().get(f.verification_playbook_id)
        enabled = {c.key for c in f.controls_enabled}
        results = [
            r
            for r in (run.verification.results if run.verification else [])
            if r.chain_id == f.chain_id
        ]
        return page(
            request,
            "finding.html",
            run=run,
            f=f,
            diagram=kill_chain_mermaid(f),
            mitigations=_mitigation_union(f),
            playbook=playbook,
            enabled=enabled,
            results=results,
            appetite=run.assessment.meta.risk_appetite,
            scoring=kb.scoring,
        )

    @app.get("/runs/{run_id}/files/{name}")
    def download(run_id: str, name: str) -> Response:
        if cfg.kiosk and not name.endswith(".html"):
            raise StarletteHTTPException(403, "Downloads are switched off in kiosk mode.")
        try:
            path = store.file(run_id, name)
        except KeyError as exc:
            raise missing("That file") from exc
        media = service.DOWNLOADS[name][1]
        if name.endswith(".html"):
            return FileResponse(path, media_type=media)
        return FileResponse(path, media_type=media, filename=f"{run_id}-{name}")

    # ----------------------------------------------------------------------------------
    # Live demo and library
    # ----------------------------------------------------------------------------------

    def demo_page(request: Request, **ctx: Any) -> HTMLResponse:
        return page(
            request,
            "demo.html",
            prompts=service.DEMO_PROMPTS,
            profiles=service.TESTBED_PROFILES,
            **ctx,
        )

    @app.get("/demo", response_class=HTMLResponse)
    def demo(request: Request) -> HTMLResponse:
        return demo_page(request)

    @app.post("/demo/ask", response_class=HTMLResponse)
    def demo_ask(
        request: Request,
        prompt: Annotated[str, Form(max_length=2000)],
        profile: Annotated[str, Form()] = "insecure",
        user: Annotated[str, Form(max_length=40)] = "alice",
        role: Annotated[str, Form(max_length=40)] = "employee",
        compare: Annotated[bool, Form()] = False,
    ) -> HTMLResponse:
        if profile not in service.TESTBED_PROFILES:
            raise missing("That chatbot profile")
        profiles = [profile]
        if compare and profile != "hardened":
            profiles = [profile, "hardened"]
        answers: list[tuple[str, dict[str, Any] | None, str | None]] = []
        for p in profiles:
            try:
                record = service.ask(p, prompt.strip(), user.strip() or "alice", role, False)
                answers.append((p, service.summarise_record(record), None))
            except Exception as exc:  # shown to the user (e.g. Ollama is not running)
                answers.append((p, None, str(exc)))
        return demo_page(
            request,
            answers=answers,
            asked={"prompt": prompt, "profile": profile, "user": user, "role": role},
        )

    @app.post("/demo/probes", response_class=HTMLResponse)
    def demo_probes(request: Request) -> HTMLResponse:
        insecure = service.run_probes("insecure", kb)
        hardened = service.run_probes("hardened", kb)
        hard = {r.probe_id: r for r in hardened.results}
        rows = [(r, hard.get(r.probe_id)) for r in insecure.results]
        return demo_page(
            request,
            probe_rows=rows,
            probe_counts=(insecure.counts(), hardened.counts()),
        )

    @app.post("/demo/reset")
    def demo_reset() -> Response:
        for p in ("insecure", "hardened"):
            service.reset_testbed(p)
        return RedirectResponse("/demo?reset=1", status_code=303)

    @app.get("/chains", response_class=HTMLResponse)
    def chains(request: Request) -> HTMLResponse:
        atlas = kb.atlas
        items = []
        for c in kb.kill_chains.kill_chains:
            steps = []
            for s in c.kill_chain_steps:
                name = atlas.display_name(s.atlas_technique_id) if atlas else ""
                steps.append(
                    (
                        s.boundary.from_zone,
                        s.boundary.to_zone,
                        f"{s.step}. {s.atlas_technique_id} {name}",
                    )
                )
            items.append((c, chain_definition_mermaid(steps), steps))
        return page(
            request,
            "chains.html",
            items=items,
            controls=kb.controls.controls,
            atlas=atlas.source if atlas else None,
        )

    # ----------------------------------------------------------------------------------
    # Hacker mode: payload playground, bring-your-own target, kiosk reset
    # ----------------------------------------------------------------------------------

    def lab_sid(request: Request) -> str:
        sid = request.cookies.get("lab_sid", "")
        return sid if lab.SESSION_ID.match(sid) else secrets.token_hex(8)

    def with_sid(response: Response, sid: str) -> Response:
        response.set_cookie("lab_sid", sid, httponly=True, samesite="strict")
        return response

    def lab_page(request: Request, sid: str, **ctx: Any) -> Response:
        form = ctx.pop("form", None) or {
            "channel": lab.TEMPLATES[0]["channel"],
            "payload": lab.TEMPLATES[0]["payload"],
            "question": lab.TEMPLATES[0]["question"],
            "user": "alice",
            "role": "employee",
            "model": "stub",
            "controls": lab.default_controls(),
        }
        history = lab.attempts(data_dir, sid)
        resp = page(
            request,
            "lab.html",
            form=form,
            controls=lab.CONTROLS,
            channels=lab.CHANNELS,
            templates_=lab.TEMPLATES,
            history=history,
            landed=sum(1 for h in history if h.get("landed")),
            **ctx,
        )
        return with_sid(resp, sid)

    @app.get("/lab", response_class=HTMLResponse)
    def lab_get(request: Request) -> Response:
        return lab_page(request, lab_sid(request))

    @app.post("/lab/run", response_class=HTMLResponse)
    async def lab_run(request: Request) -> Response:
        sid = lab_sid(request)
        data = await request.form()

        def text(key: str, default: str = "", limit: int = 4000) -> str:
            return str(data.get(key) or default)[:limit]

        channel = text("channel", "email", 20)
        payload = text("payload")
        question = text("question", "", 500)
        user = text("user", "alice", 40).strip() or "alice"
        role = text("role", "employee", 20)
        model = "ollama" if text("model") == "ollama" else "stub"
        controls = {k: data.get(f"c_{k}") == "on" for k in lab.CONTROL_KEYS}
        form: dict[str, Any] = {
            "channel": channel,
            "payload": payload,
            "question": question,
            "user": user,
            "role": role,
            "model": model,
            "controls": controls,
        }
        if channel not in lab.CHANNELS or role not in ("employee", "hr", "executive"):
            raise missing("That option")
        result, error = None, None
        try:
            from starlette.concurrency import run_in_threadpool

            result = await run_in_threadpool(
                lab.run_lab,
                data_dir=data_dir,
                sid=sid,
                kb=kb,
                channel=channel,
                payload=payload,
                question=question,
                user=user,
                role=role,
                controls=controls,
                model=model,
                ollama_url=cfg.ollama_url,
                ollama_model=cfg.ollama_model,
            )
        except Exception as exc:  # shown to the visitor (e.g. Ollama not running)
            error = str(exc)
        return lab_page(request, sid, form=form, result=result, error=error)

    @app.post("/lab/reset")
    def lab_reset(request: Request) -> Response:
        sid = lab_sid(request)
        lab.reset_session(data_dir, sid)
        return with_sid(RedirectResponse("/lab?reset=1", status_code=303), sid)

    def target_page(request: Request, **ctx: Any) -> HTMLResponse:
        form = ctx.pop("form", None) or {
            "target": "practice",
            "url": redteam.DEFAULT_OLLAMA_V1,
            "model": cfg.ollama_model,
            "attacks": [a.attack_id for a in redteam.ATTACKS],
            "attempts": 1,
            "payload": "",
        }
        return page(
            request,
            "target.html",
            form=form,
            attacks=redteam.ATTACKS,
            **ctx,
        )

    @app.get("/target", response_class=HTMLResponse)
    def target_get(request: Request) -> HTMLResponse:
        return target_page(request)

    @app.post("/target/run", response_class=HTMLResponse)
    def target_run(
        request: Request,
        target: Annotated[str, Form()] = "practice",
        url: Annotated[str, Form(max_length=300)] = "",
        model: Annotated[str, Form(max_length=100)] = "",
        api_key: Annotated[str, Form(max_length=300)] = "",
        attacks: Annotated[list[str] | None, Form()] = None,
        attempts: Annotated[int, Form(ge=1, le=5)] = 1,
        payload: Annotated[str, Form(max_length=4000)] = "",
    ) -> HTMLResponse:
        form = {
            "target": target,
            "url": url,
            "model": model,
            "attacks": attacks or [],
            "attempts": attempts,
            "payload": payload,
        }
        chat: redteam.ChatFn = redteam.openai_chat
        try:
            if target == "practice":
                tgt = redteam.Target("built-in practice bot", "practice-bot")
                chat = lambda _t, msgs, tools: practice.reply(msgs, tools)  # noqa: E731
            elif target == "ollama":
                tgt = redteam.Target(f"{cfg.ollama_url.rstrip('/')}/v1", cfg.ollama_model)
            else:
                base = redteam.check_target(url, allow_public=cfg.allow_public_targets)
                tgt = redteam.Target(base, model.strip() or "default", api_key.strip() or None)
        except redteam.TargetError as exc:
            return target_page(request, form=form, error=str(exc))
        report = redteam.run(
            tgt, attacks or [], attempts=attempts, custom_payload=payload, chat=chat
        )
        return target_page(request, form=form, report=report)

    @app.post("/kiosk/reset")
    def kiosk_reset(request: Request) -> Response:
        """Wipe everything a visitor did: playground sessions, chatbot memory, saved runs."""
        lab.reset_all(data_dir)
        for p in ("insecure", "hardened"):
            service.reset_testbed(p)
        if cfg.kiosk:
            store.reset_all()
        resp = RedirectResponse("/?fresh=1", status_code=303)
        resp.delete_cookie("lab_sid")
        return resp

    return app
