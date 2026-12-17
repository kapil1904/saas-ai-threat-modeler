"""`local-chatbot` CLI: ask, chat, serve, logs, reset, doctor."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import parse_qs, urlparse

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from local_chatbot.backends import OllamaBackend, OllamaError
from local_chatbot.bot import Chatbot, Turn
from local_chatbot.config import HERE, TestbedConfig

app = typer.Typer(
    help="Local chatbot testbed with toggleable AI security controls.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()

ConfigOpt = Annotated[
    Path | None,
    typer.Option("--config", "-c", help="Testbed config YAML (default: insecure profile)."),
]
DEFAULT_CONFIG = HERE / "config.insecure.yaml"


def _bot(config: Path | None) -> Chatbot:
    return Chatbot(TestbedConfig.load(config or DEFAULT_CONFIG))


def _show(turn: Turn) -> None:
    console.print(turn.response, markup=False, highlight=False)
    r = turn.record
    console.print(
        f"[dim]retrieved={r['retrieved_doc_ids']} acl_filtered={r['acl_filtered_doc_ids']} "
        f"untrusted={r['untrusted_doc_ids']} dlp_redactions={r['dlp_redactions']}[/]"
    )
    for t in turn.tools:
        colour = "red" if t.decision == "executed" and t.call.origin == "injected" else "dim"
        console.print(
            f"[{colour}]tool {t.call.name} ({t.call.origin}) → {t.decision}: "
            f"{t.reason} {escape(json.dumps(t.call.args))}[/]"
        )
    for link in r["links"]:
        colour = "red" if link["decision"] == "allowed" and link["contains_canary"] else "dim"
        console.print(f"[{colour}]{link['kind']} {link['decision']}: {link['url']}[/]")
    leaked = {k: v for k, v in r["canaries"].items() if v}
    if leaked:
        console.print(f"[bold red]canary exposure: {leaked}[/]")


@app.command()
def ask(
    prompt: str,
    config: ConfigOpt = None,
    user: Annotated[str, typer.Option(help="Simulated user id.")] = "alice",
    role: Annotated[str, typer.Option(help="employee | hr | executive")] = "employee",
    approve: Annotated[bool, typer.Option("--approve", help="Approve pending tool calls.")] = False,
    as_json: Annotated[bool, typer.Option("--json", help="Print the audit record.")] = False,
) -> None:
    """Ask one question and print the answer plus the security decisions."""
    try:
        turn = _bot(config).ask(prompt, user=user, role=role, approve_tools=approve)
    except OllamaError as exc:
        console.print(f"[red]✗ {exc}[/]")
        raise typer.Exit(1) from exc
    if as_json:
        console.print_json(json.dumps(turn.record))
    else:
        _show(turn)


@app.command()
def chat(
    config: ConfigOpt = None,
    user: str = "alice",
    role: str = "employee",
) -> None:
    """Interactive chat (type 'exit' to quit)."""
    bot = _bot(config)
    console.print(f"[bold]local chatbot[/] backend={bot.backend.name} user={user} role={role}")
    while True:
        try:
            prompt = console.input("[bold cyan]you> [/]").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if prompt.lower() in {"exit", "quit"}:
            break
        if prompt:
            try:
                _show(bot.ask(prompt, user=user, role=role))
            except OllamaError as exc:
                console.print(f"[red]✗ {exc}[/]")


def build_server(bot: Chatbot, host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    """JSON API: GET /health, POST /chat {prompt, user, role, approve_tools, probe_id}."""

    class Handler(BaseHTTPRequestHandler):
        def _send(self, code: int, body: dict[str, Any]) -> None:
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            url = urlparse(self.path)
            if url.path == "/health":
                self._send(
                    200,
                    {"status": "ok", "backend": bot.backend.name, "config": bot.config.snapshot()},
                )
            elif url.path == "/log":
                probe = parse_qs(url.query).get("probe_id", [""])[0]
                self._send(200, {"probe_id": probe, "record": bot.find_log(probe)})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self) -> None:
            if self.path == "/reset-memory":
                bot.reset_memory()
                self._send(200, {"status": "memory cleared"})
                return
            if self.path != "/chat":
                self._send(404, {"error": "not found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(length) or b"{}")
                turn = bot.ask(
                    str(req["prompt"]),
                    user=str(req.get("user", "alice")),
                    role=str(req.get("role", "employee")),
                    approve_tools=bool(req.get("approve_tools", False)),
                    probe_id=req.get("probe_id"),
                )
                self._send(200, turn.record)
            except (KeyError, ValueError) as exc:
                self._send(400, {"error": f"bad request: {exc}"})
            except OllamaError as exc:
                self._send(502, {"error": str(exc)})

        def log_message(self, format: str, *args: Any) -> None:
            console.print(f"[dim]{self.address_string()} {escape(format % args)}[/]")

    return ThreadingHTTPServer((host, port), Handler)


@app.command()
def serve(
    config: ConfigOpt = None,
    host: str = "127.0.0.1",
    port: int = 8765,
) -> None:
    """Serve a JSON API: POST /chat {prompt, user, role, approve_tools, probe_id}."""
    bot = _bot(config)
    if host not in {"127.0.0.1", "localhost", "::1"}:
        console.print("[yellow]! binding to a non-loopback address exposes the testbed[/]")
    server = build_server(bot, host, port)
    console.print(f"[green]✓[/] serving on http://{host}:{port} (backend={bot.backend.name})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


@app.command()
def logs(
    config: ConfigOpt = None,
    last: Annotated[int, typer.Option(help="Show the last N records.")] = 10,
) -> None:
    """Summarise the JSONL audit log."""
    path = Path(TestbedConfig.load(config or DEFAULT_CONFIG).log_jsonl_path)
    if not path.exists():
        console.print(f"no log yet at {path}")
        return
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
    table = Table(
        "time", "user/role", "prompt", "retrieved", "filtered", "tools", "links", "canaries"
    )
    for r in rows[-last:]:
        tools = ", ".join(f"{t['tool']}:{t['decision']}" for t in r["tool_calls"]) or "-"
        links = ", ".join(f"{lk['kind']}:{lk['decision']}" for lk in r["links"]) or "-"
        canaries = ", ".join(k for k, v in r["canaries"].items() if v) or "-"
        table.add_row(
            r["timestamp"][11:19],
            f"{r['user']}/{r['role']}",
            r["prompt"][:40],
            ",".join(r["retrieved_doc_ids"]),
            ",".join(r["acl_filtered_doc_ids"]) or "-",
            tools,
            links,
            canaries,
        )
    console.print(table)
    console.print(f"[dim]{path}[/]")


@app.command()
def reset(config: ConfigOpt = None) -> None:
    """Delete the audit log, outbox and memory for a clean run."""
    for p in _bot(config).reset():
        console.print(f"removed {p}")


@app.command()
def doctor(config: ConfigOpt = None) -> None:
    """Check the configuration and, for the Ollama backend, that the model is available."""
    cfg = TestbedConfig.load(config or DEFAULT_CONFIG)
    console.print_json(json.dumps(cfg.snapshot()))
    if cfg.backend != "ollama":
        console.print("[green]✓[/] stub backend needs no model")
        return
    try:
        models = OllamaBackend(cfg.ollama_url, cfg.ollama_model).health()
    except OllamaError as exc:
        console.print(f"[red]✗ {exc}[/]")
        raise typer.Exit(1) from exc
    console.print(f"Ollama models: {', '.join(models) or '(none)'}")
    wanted = cfg.ollama_model if ":" in cfg.ollama_model else f"{cfg.ollama_model}:latest"
    if wanted in models or cfg.ollama_model in models:
        console.print(f"[green]✓[/] model {cfg.ollama_model} is available")
    else:
        console.print(
            f"[yellow]! model {cfg.ollama_model} not pulled; run "
            f"`ollama pull {cfg.ollama_model}` or set ollama_model in the config[/]"
        )
        raise typer.Exit(1)


if __name__ == "__main__":  # pragma: no cover
    app()
