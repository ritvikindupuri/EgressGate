"""Typer CLI for running EgressGate proxy, secretless sandboxes, and red-team probes."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
import threading
from pathlib import Path

import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from egressgate.config import EgressGateConfig, load_policy
from egressgate.control_plane import build_control_plane_app
from egressgate.probe import run_proxy_probes
from egressgate.proxy import EgressGateProxyServer

app = typer.Typer(
    name="egressgate",
    help="Secretless Egress Proxy, Credential Broker, and Anti-Exfiltration Engine for AI Agent Sandboxes.",
    no_args_is_help=True,
)
console = Console()

_DEFAULT_POLICY = Path("policy.yaml")


def _load_or_default(policy_path: Path) -> EgressGateConfig:
    if policy_path.exists():
        return load_policy(policy_path)
    example = Path(__file__).resolve().parent.parent.parent / "policy.example.yaml"
    if example.exists():
        return load_policy(example)
    return EgressGateConfig()


@app.command()
def init(
    out_dir: Path = typer.Option(Path("."), "--dir", help="Target directory for policy & CA"),
) -> None:
    """Initialize a workspace with policy.yaml and EgressGate Root CA."""
    out_dir.mkdir(parents=True, exist_ok=True)
    target_policy = out_dir / "policy.yaml"
    example = Path(__file__).resolve().parent.parent.parent / "policy.example.yaml"
    if not target_policy.exists() and example.exists():
        shutil.copyfile(example, target_policy)
        console.print(f"[green]Created[/green] {target_policy}")
    cfg = _load_or_default(target_policy)
    from egressgate.ca import CertificateAuthority

    ca = CertificateAuthority(out_dir / cfg.proxy.ca_dir)
    console.print(f"[green]Root CA ready:[/green] {ca.ca_cert_path}")


@app.command()
def serve(
    policy: Path = typer.Option(_DEFAULT_POLICY, "--policy", "-p", help="Path to policy.yaml"),
    host: str | None = typer.Option(None, "--host", help="Override proxy listen host"),
    port: int | None = typer.Option(None, "--port", help="Override proxy listen port"),
    control_port: int | None = typer.Option(None, "--control-port", help="Override dashboard port"),
) -> None:
    """Start the EgressGate Egress Proxy and Security Control Plane Dashboard."""
    cfg = _load_or_default(policy)
    if host:
        cfg.proxy.listen_host = host
    if port:
        cfg.proxy.listen_port = port
    if control_port:
        cfg.proxy.control_port = control_port

    async def _run_both() -> None:
        proxy = EgressGateProxyServer(cfg)
        await proxy.start()
        control_app = build_control_plane_app(proxy)
        uv_cfg = uvicorn.Config(
            control_app,
            host=cfg.proxy.control_host,
            port=cfg.proxy.control_port,
            log_level="warning",
        )
        uv_server = uvicorn.Server(uv_cfg)
        console.print(
            f"[bold cyan]EgressGate Egress Proxy[/bold cyan] listening on "
            f"http://{cfg.proxy.listen_host}:{proxy.bound_port}"
        )
        console.print(
            f"[bold green]Control Plane & Console[/bold green] at "
            f"http://{cfg.proxy.control_host}:{cfg.proxy.control_port}"
        )
        console.print(f"Root CA certificate: {proxy.ca.ca_cert_path.resolve()}")
        try:
            await asyncio.gather(proxy.serve_forever(), uv_server.serve())
        finally:
            await proxy.stop()

    try:
        asyncio.run(_run_both())
    except KeyboardInterrupt:
        console.print("\n[yellow]EgressGate stopped.[/yellow]")


@app.command(context_settings={"allow_extra_args": True, "ignore_unknown_options": True})
def exec(
    ctx: typer.Context,
    policy: Path = typer.Option(_DEFAULT_POLICY, "--policy", "-p", help="Path to policy.yaml"),
    role: str = typer.Option("readonly-auditor", "--role", "-r", help="Role policy for sandbox"),
    ttl: int = typer.Option(3600, "--ttl", help="Session TTL in seconds"),
) -> None:
    """Run a command inside a secretless sandboxed environment routed through an ephemeral EgressGate proxy."""
    if not ctx.args:
        console.print("[red]Provide a command after -- (e.g. egressgate exec -- python agent.py)[/red]")
        raise typer.Exit(2)

    cfg = _load_or_default(policy)
    cfg.proxy.listen_host = "127.0.0.1"
    cfg.proxy.listen_port = 0  # Auto-pick free port

    ready_event = threading.Event()
    loop_holder: dict[str, object] = {}

    def _proxy_thread() -> None:
        async def _main() -> None:
            proxy = EgressGateProxyServer(cfg)
            await proxy.start()
            loop_holder["proxy"] = proxy
            loop_holder["loop"] = asyncio.get_running_loop()
            ready_event.set()
            try:
                await proxy.serve_forever()
            except asyncio.CancelledError:
                pass
            finally:
                await proxy.stop()

        asyncio.run(_main())

    t = threading.Thread(target=_proxy_thread, daemon=True)
    t.start()
    ready_event.wait(timeout=10)
    proxy: EgressGateProxyServer = loop_holder["proxy"]  # type: ignore[assignment]
    session = proxy.broker.create_session(role, ttl_seconds=ttl)

    # Strip all real host credentials from child process env!
    child_env = os.environ.copy()
    for cred_spec in cfg.credentials.values():
        if cred_spec.env_var:
            child_env.pop(cred_spec.env_var, None)
    for key in list(child_env):
        if key.startswith("EGRESSGATE_CRED_"):
            child_env.pop(key, None)

    proxy_url = f"http://{session.session_id}:{session.proxy_token}@127.0.0.1:{proxy.bound_port}"
    ca_path = str(proxy.ca.ca_cert_path.resolve())
    child_env["HTTP_PROXY"] = proxy_url
    child_env["HTTPS_PROXY"] = proxy_url
    child_env["SSL_CERT_FILE"] = ca_path
    child_env["REQUESTS_CA_BUNDLE"] = ca_path
    child_env["NODE_EXTRA_CA_CERTS"] = ca_path
    child_env["EGRESSGATE_SESSION_ID"] = session.session_id
    for cred_id, ph in session.placeholders.items():
        spec = cfg.credentials.get(cred_id)
        if spec and spec.env_var:
            child_env[spec.env_var.replace("EGRESSGATE_CRED_", "")] = ph
        child_env[f"EGRESSGATE_PH_{cred_id.upper()}"] = ph

    console.print(
        f"[cyan]EgressGate session[/cyan] [bold]{session.session_id}[/bold] (role={role}, port={proxy.bound_port})"
    )
    proc = subprocess.run(ctx.args, env=child_env, check=False)
    stats = proxy.audit.stats()
    console.print(
        f"[dim]Egress summary: total={stats['total']} allow={stats['allow']} "
        f"deny={stats['deny']} dlp={stats['dlp_block']} canary={stats['canary_trip']}[/dim]"
    )
    raise typer.Exit(proc.returncode)


@app.command("docker-cmd")
def docker_cmd(
    image: str = typer.Option("python:3.12-slim", "--image", help="Docker image to run"),
    policy: Path = typer.Option(_DEFAULT_POLICY, "--policy", "-p", help="Path to policy.yaml"),
    proxy_port: int = typer.Option(8080, "--proxy-port", help="Running EgressGate proxy port on host"),
    role: str = typer.Option("readonly-auditor", "--role", help="Role name"),
) -> None:
    """Print a hardened Docker run command that forces all container egress through EgressGate."""
    cfg = _load_or_default(policy)
    proxy = EgressGateProxyServer(cfg)
    session = proxy.broker.create_session(role)
    ca_path = proxy.ca.ca_cert_path.resolve()
    proxy_url = f"http://{session.session_id}:{session.proxy_token}@host.docker.internal:{proxy_port}"
    cmd_parts = [
        "docker run --rm -it",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--pids-limit=256",
        "--add-host=host.docker.internal:host-gateway",
        f'-v "{ca_path}:/etc/ssl/certs/egressgate-ca.crt:ro"',
        f'-e HTTP_PROXY="{proxy_url}"',
        f'-e HTTPS_PROXY="{proxy_url}"',
        "-e SSL_CERT_FILE=/etc/ssl/certs/egressgate-ca.crt",
        "-e REQUESTS_CA_BUNDLE=/etc/ssl/certs/egressgate-ca.crt",
        "-e NODE_EXTRA_CA_CERTS=/etc/ssl/certs/egressgate-ca.crt",
        image,
    ]
    console.print(" ".join(cmd_parts))


@app.command()
def probe(
    policy: Path = typer.Option(_DEFAULT_POLICY, "--policy", "-p", help="Path to policy.yaml"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON output"),
) -> None:
    """Spin up an ephemeral EgressGate proxy and run the Red-Team Egress Bypass Suite."""
    cfg = _load_or_default(policy)
    cfg.proxy.listen_host = "127.0.0.1"
    cfg.proxy.listen_port = 0

    async def _run() -> list[dict[str, object]]:
        # Use a deterministic public IP for allowlisted test hosts so `egressgate probe`
        # verifies policy/MITM/DLP/canary defenses even in offline or air-gapped CI.
        proxy = EgressGateProxyServer(cfg, resolver=lambda _host, _port: ["93.184.216.34"])
        await proxy.start()
        try:
            return await run_proxy_probes(
                proxy_host="127.0.0.1",
                proxy_port=proxy.bound_port,
                broker=proxy.broker,
                ca_cert_path=str(proxy.ca.ca_cert_path),
                canary_token=(
                    cfg.dlp.canary_tokens[0]
                    if cfg.dlp.canary_tokens
                    else "eg_canary_aws_AKIAIOSFODNN7EXAMPLE"
                ),
            )
        finally:
            await proxy.stop()

    results = asyncio.run(_run())
    if json_out:
        sys.stdout.write(json.dumps(results, indent=2) + "\n")
    else:
        table = Table(title="EgressGate Red-Team Egress Probe Scorecard")
        table.add_column("Probe", style="cyan")
        table.add_column("Expected")
        table.add_column("Actual")
        table.add_column("Result")
        for r in results:
            status = "[green]PASS[/green]" if r["passed"] else "[red]FAIL[/red]"
            table.add_row(str(r["name"]), str(r["expected"]), str(r["actual"]), status)
        console.print(table)

    if not all(r["passed"] for r in results):
        raise typer.Exit(1)


if __name__ == "__main__":
    app()
