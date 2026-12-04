"""Standalone NetSentry CLI powered by Click and Rich."""

from __future__ import annotations

import asyncio
import json
import sys
from typing import Any

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
import uvicorn

from backend.app.config.settings import load_settings
from backend.app.core.exceptions import NetSentryError
from backend.app.main import ServiceContainer, build_services, create_app

console = Console()


def _run(coro):
    return asyncio.run(coro)


async def _with_services(fn, *, offline: bool = False):
    cfg = load_settings()
    if offline:
        cfg.local_only_mode = True
        cfg.ai_enabled = False
    services: ServiceContainer = await build_services(cfg)
    try:
        return await fn(services)
    finally:
        await services.monitoring.stop()
        await services.discovery.stop()
        await services.db.close()


def _print_json(data: Any) -> None:
    click.echo(json.dumps(data, indent=2, default=str))


@click.group(invoke_without_command=True)
@click.pass_context
def cli(ctx: click.Context) -> None:
    """NetSentry — See Your Network. Understand Every Threat. (911's LAB)"""
    if ctx.invoked_subcommand is None:
        console.print(
            Panel.fit(
                "[bold cyan]NetSentry v1.0.0[/bold cyan] — [white]911's LAB[/white]\n"
                "[dim]See Your Network. Understand Every Threat.[/dim]\n\n"
                "Run [bold]netsentry --help[/bold] to view all commands, or [bold]netsentry doctor[/bold] to inspect capabilities.",
                border_style="bright_blue",
            )
        )


@cli.command()
@click.option("--json-output", "--json", "as_json", is_flag=True, help="Output as JSON.")
def version(as_json: bool) -> None:
    """Show NetSentry version and branding."""
    cfg = load_settings()
    payload = {
        "app": cfg.app_name,
        "version": cfg.version,
        "organization": cfg.organization,
    }
    if as_json:
        _print_json(payload)
    else:
        console.print(f"[bold cyan]{cfg.app_name}[/bold cyan] v{cfg.version} ({cfg.organization})")


@cli.command()
@click.option("--json-output", "--json", "as_json", is_flag=True, help="Output as JSON.")
def doctor(as_json: bool) -> None:
    """Inspect OS, architecture, permissions, and network monitoring capabilities."""
    async def _op(svc: ServiceContainer):
        return svc.adapter.get_system_info().to_dict()

    info = _run(_with_services(_op))
    if as_json:
        _print_json(info)
        return

    console.print(
        Panel(
            f"[bold]OS:[/bold] {info['os_name']} {info['os_release']} ({info['architecture']})\n"
            f"[bold]Python:[/bold] {info['python_version']} | [bold]Termux:[/bold] {info['is_termux']} | [bold]Root:[/bold] {info['is_root']}",
            title="NetSentry System Diagnostics",
            border_style="cyan",
        )
    )
    table = Table(title="Platform Capabilities")
    table.add_column("Capability", style="cyan")
    table.add_column("Mode", style="bold")
    table.add_column("Source")
    table.add_column("Limitation / Notes")
    for cap in info["capabilities"]:
        color = "green" if cap["mode"] == "full" else ("yellow" if cap["mode"] == "limited" else "red")
        table.add_row(
            cap["name"],
            f"[{color}]{cap['mode']}[/{color}]",
            cap["source"],
            cap.get("reason") or "-",
        )
    console.print(table)


@cli.command()
@click.option("--json-output", "--json", "as_json", is_flag=True, help="Output as JSON.")
def interfaces(as_json: bool) -> None:
    """List detected network interfaces."""
    async def _op(svc: ServiceContainer):
        return [i.to_dict() for i in svc.adapter.get_interfaces()]

    items = _run(_with_services(_op))
    if as_json:
        _print_json({"interfaces": items})
        return

    table = Table(title="Network Interfaces")
    table.add_column("Name", style="cyan")
    table.add_column("Status")
    table.add_column("IPv4")
    table.add_column("Subnet")
    table.add_column("MTU")
    table.add_column("Source")
    for i in items:
        table.add_row(
            i["name"],
            i["status"],
            ", ".join(i["ipv4_addresses"]) or "-",
            i["subnet_cidr"] or "-",
            str(i["mtu"] or "-"),
            i["source"],
        )
    console.print(table)


@cli.group()
def network() -> None:
    """Network visibility and authorized local discovery."""


@network.command("info")
@click.option("--json-output", "--json", "as_json", is_flag=True, help="Output as JSON.")
def network_info(as_json: bool) -> None:
    """Show interfaces, default gateway, and configured DNS servers."""
    async def _op(svc: ServiceContainer):
        ifaces = [i.to_dict() for i in svc.adapter.get_interfaces()]
        gw = svc.adapter.get_gateway().to_dict()
        dns, dns_src = svc.adapter.get_dns_servers()
        return {"interfaces": ifaces, "gateway": gw, "dns": {"servers": dns, "source": dns_src}}

    data = _run(_with_services(_op))
    if as_json:
        _print_json(data)
        return

    gw = data["gateway"]
    console.print(
        Panel(
            f"[bold]Gateway:[/bold] {gw['ip_address'] or 'Unavailable'} ({gw['source']})"
            f"{' [yellow](inferred)[/yellow]' if gw.get('inferred') else ''}\n"
            f"[bold]DNS Servers:[/bold] {', '.join(data['dns']['servers']) or 'Unavailable'} ({data['dns']['source']})",
            title="Network Info",
            border_style="blue",
        )
    )


@network.command("discover")
@click.option("--subnet", default=None, help="Authorized local CIDR subnet (e.g., 192.168.1.0/24).")
@click.option("--interface", "iface", default=None, help="Interface name.")
@click.option("--json-output", "--json", "as_json", is_flag=True, help="Output as JSON.")
def network_discover(subnet: str | None, iface: str | None, as_json: bool) -> None:
    """Discover devices on an authorized local subnet."""
    async def _op(svc: ServiceContainer):
        await svc.discovery.start(subnet_cidr=subnet, interface_name=iface)
        while svc.discovery.state["running"]:
            await asyncio.sleep(0.25)
        return svc.discovery.get_status()

    try:
        res = _run(_with_services(_op))
    except NetSentryError as exc:
        if as_json:
            _print_json({"error": exc.error_code, "message": exc.message})
        else:
            console.print(f"[red]Scope/Validation Error:[/red] {exc.message}")
        sys.exit(2)

    if as_json:
        _print_json(res)
        return
    console.print(
        f"[green]Discovery finished[/green] on {res['subnet_cidr']}: "
        f"{res['devices_found']} device(s) found ({res['new_devices']} new)."
    )


@cli.group()
def monitor() -> None:
    """Live network monitoring controls."""


@monitor.command("start")
@click.option("--interval", default=5, show_default=True, help="Sampling interval in seconds.")
@click.option("--interface", "iface", default=None, help="Target network interface.")
@click.option("--duration", default=10, show_default=True, help="Duration in seconds (0 = until Ctrl+C).")
@click.option("--offline", is_flag=True, help="Run strictly in local-only mode.")
@click.option("--json-output", "--json", "as_json", is_flag=True, help="Output as JSON.")
def monitor_start(
    interval: int, iface: str | None, duration: int, offline: bool, as_json: bool
) -> None:
    """Start live network monitoring session."""
    async def _op(svc: ServiceContainer):
        status = await svc.monitoring.start(interface_name=iface, interval_seconds=interval)
        if duration > 0:
            await asyncio.sleep(duration)
        else:
            try:
                while True:
                    await asyncio.sleep(1)
            except asyncio.CancelledError:
                pass
        samples = svc.monitoring.get_recent_samples(50)
        final_status = await svc.monitoring.stop()
        return {"status": final_status, "samples": samples}

    res = _run(_with_services(_op, offline=offline))
    if as_json:
        _print_json(res)
        return

    table = Table(title=f"Monitoring Session {res['status']['session_id']} ({res['status']['measurement_mode']})")
    table.add_column("Timestamp")
    table.add_column("Health")
    table.add_column("Latency (ms)")
    table.add_column("DNS (ms)")
    table.add_column("Gateway")
    for s in res["samples"]:
        table.add_row(
            s["timestamp"],
            str(s["health_score"]),
            str(s["latency_ms"] if s["latency_ms"] is not None else "N/A"),
            str(s["dns_resolution_ms"] if s["dns_resolution_ms"] is not None else "N/A"),
            "Up" if s["gateway_reachable"] else ("Down" if s["gateway_reachable"] is False else "Unknown"),
        )
    console.print(table)


@monitor.command("status")
@click.option("--json-output", "--json", "as_json", is_flag=True, help="Output as JSON.")
def monitor_status(as_json: bool) -> None:
    """Show latest recorded monitoring session status."""
    from sqlalchemy import desc, select
    from backend.app.database.models import MonitoringSession

    async def _op(svc: ServiceContainer):
        async with svc.db.session() as db:
            sess = await db.scalar(
                select(MonitoringSession).order_by(desc(MonitoringSession.started_at))
            )
            if not sess:
                return {"status": "no_sessions_yet"}
            return {
                "session_id": sess.id,
                "status": sess.status,
                "interface_name": sess.interface_name,
                "interval_seconds": sess.interval_seconds,
                "samples_collected": sess.samples_collected,
                "started_at": sess.started_at.isoformat() if sess.started_at else None,
                "ended_at": sess.ended_at.isoformat() if sess.ended_at else None,
            }

    data = _run(_with_services(_op))
    if as_json:
        _print_json(data)
    else:
        console.print(data)


@monitor.command("stop")
def monitor_stop() -> None:
    """Stop any stale running monitoring sessions in the local database."""
    from sqlalchemy import select
    from backend.app.database.models import MonitoringSession

    async def _op(svc: ServiceContainer):
        async with svc.db.session() as db:
            rows = (
                await db.scalars(
                    select(MonitoringSession).where(MonitoringSession.status.in_(["running", "paused"]))
                )
            ).all()
            for r in rows:
                r.status = "stopped"
            await db.commit()
            return len(rows)

    count = _run(_with_services(_op))
    console.print(f"Marked {count} session(s) as stopped.")


@cli.command()
@click.option("--json-output", "--json", "as_json", is_flag=True, help="Output as JSON.")
def devices(as_json: bool) -> None:
    """List discovered local devices."""
    from sqlalchemy import select
    from backend.app.database.models import DiscoveredDevice

    async def _op(svc: ServiceContainer):
        async with svc.db.session() as db:
            rows = (await db.scalars(select(DiscoveredDevice).order_by(DiscoveredDevice.ip_address))).all()
            return [
                {
                    "id": d.id,
                    "ip_address": d.ip_address,
                    "mac_address": d.mac_address,
                    "hostname": d.hostname,
                    "status": d.status,
                    "classification": d.classification,
                    "last_seen": d.last_seen.isoformat() if d.last_seen else None,
                }
                for d in rows
            ]

    items = _run(_with_services(_op))
    if as_json:
        _print_json({"devices": items})
        return
    table = Table(title="Discovered Devices")
    table.add_column("IP")
    table.add_column("Hostname")
    table.add_column("MAC")
    table.add_column("Status")
    table.add_column("Class")
    for d in items:
        table.add_row(d["ip_address"], d["hostname"] or "-", d["mac_address"] or "-", d["status"], d["classification"])
    console.print(table)


@cli.command()
@click.option("--severity", default=None, help="Filter by severity.")
@click.option("--json-output", "--json", "as_json", is_flag=True, help="Output as JSON.")
def alerts(severity: str | None, as_json: bool) -> None:
    """Show recorded security alerts."""
    async def _op(svc: ServiceContainer):
        return await svc.alerts.list_alerts(severity=severity)

    items = _run(_with_services(_op))
    if as_json:
        _print_json({"alerts": items})
        return
    table = Table(title="Security Alerts")
    table.add_column("ID")
    table.add_column("Severity")
    table.add_column("Detection")
    table.add_column("Status")
    table.add_column("Confidence")
    for a in items:
        table.add_row(
            a["id"],
            a["severity"],
            a["detection_name"],
            a["status"],
            f"{round(a['confidence'] * 100)}%",
        )
    console.print(table)


@cli.command()
@click.option("--json-output", "--json", "as_json", is_flag=True, help="Output as JSON.")
def threats(as_json: bool) -> None:
    """Evaluate defensive detection rules and display rules & findings."""
    async def _op(svc: ServiceContainer):
        rules = await svc.detection.list_rules()
        findings = await svc.detection.evaluate()
        ingested = await svc.alerts.ingest_findings(findings)
        return {"rules_count": len(rules), "findings_count": len(findings), "alerts": ingested}

    res = _run(_with_services(_op))
    if as_json:
        _print_json(res)
    else:
        console.print(
            f"Evaluated [bold]{res['rules_count']}[/bold] rules -> "
            f"[bold]{res['findings_count']}[/bold] active finding(s)."
        )


@cli.command()
@click.option("--format", "fmt", type=click.Choice(["json", "csv", "html"]), default="json", show_default=True)
@click.option("--json-output", "--json", "as_json", is_flag=True, help="Output metadata as JSON.")
def report(fmt: str, as_json: bool) -> None:
    """Export a NetSentry monitoring and security report."""
    async def _op(svc: ServiceContainer):
        return await svc.reports.export_report(fmt=fmt)

    res = _run(_with_services(_op))
    if as_json:
        _print_json(res)
    else:
        console.print(f"[green]Report exported:[/green] {res['path']} ({res['size_bytes']} bytes)")


@cli.command()
@click.option("--host", default="127.0.0.1", show_default=True, help="Bind address (default local-only).")
@click.option("--port", default=8765, show_default=True, help="Port to listen on.")
def dashboard(host: str, port: int) -> None:
    """Launch the NetSentry backend server and web dashboard."""
    cfg = load_settings()
    cfg.host = host
    cfg.port = port
    try:
        cfg.validate_security_posture()
    except NetSentryError as exc:
        console.print(f"[red]Security Error:[/red] {exc.message}")
        sys.exit(2)

    console.print(
        Panel.fit(
            f"[bold cyan]NetSentry Dashboard[/bold cyan]\n"
            f"Listening on [bold]http://{host}:{port}[/bold]\n"
            f"Local-only security binding: {'enabled' if cfg.is_local_binding else 'DISABLED (token auth required)'}",
            border_style="cyan",
        )
    )
    uvicorn.run(create_app(cfg), host=host, port=port, log_level="info")


@cli.group()
def config() -> None:
    """Configuration inspection commands."""


@config.command("show")
@click.option("--json-output", "--json", "as_json", is_flag=True, help="Output as JSON.")
def config_show(as_json: bool) -> None:
    """Show active NetSentry configuration with all secrets masked."""
    cfg = load_settings()
    data = cfg.to_public_dict()
    if as_json:
        _print_json(data)
    else:
        console.print_json(data=data)


if __name__ == "__main__":
    cli()
