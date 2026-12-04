"""REST API route handlers for NetSentry."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
from typing import Any

from sqlalchemy import desc, func, select
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, StreamingResponse
from starlette.routing import Route, WebSocketRoute
from starlette.websockets import WebSocket, WebSocketDisconnect

from backend.app.api.schemas import (
    AIAnalyzeSchema,
    AlertNoteSchema,
    AlertReadSchema,
    AlertResolveSchema,
    DetectionRuleUpdateSchema,
    DeviceUpdateSchema,
    DiscoveryStartSchema,
    MonitoringStartSchema,
    ProbeRunSchema,
    ReportExportSchema,
    validate_payload,
)
from backend.app.core.exceptions import NotFoundError, UnauthorizedError, ValidationError
from backend.app.core.security import verify_api_token
from backend.app.database.models import (
    DeviceHistory,
    DiscoveredDevice,
    NetworkEvent,
    NetworkInterfaceRecord,
    SecurityAlert,
    TrafficMeasurement,
    UserSettingRecord,
)
from backend.app.network.probes import dns_lookup_probe, icmp_ping_probe, tcp_connect_probe


async def _json_body(request: Request) -> dict[str, Any]:
    raw = await request.body()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValidationError("Request body must be valid JSON.") from exc
    if not isinstance(parsed, dict):
        raise ValidationError("Request body must be a JSON object.")
    return parsed


def _int_param(request: Request, name: str, *, default: int, min_val: int, max_val: int) -> int:
    raw = request.query_params.get(name)
    if raw is None:
        return default
    try:
        val = int(raw)
    except ValueError as exc:
        raise ValidationError(f"Query parameter '{name}' must be an integer.") from exc
    return max(min_val, min(val, max_val))


def _services(request: Request):
    return request.app.state.services


async def health(request: Request) -> JSONResponse:
    svc = _services(request)
    return JSONResponse(
        {
            "status": "ok",
            "app": svc.settings.app_name,
            "organization": svc.settings.organization,
            "version": svc.settings.version,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "monitoring_state": svc.monitoring.status["state"],
        }
    )


async def system_info(request: Request) -> JSONResponse:
    svc = _services(request)
    info = svc.adapter.get_system_info()
    return JSONResponse(info.to_dict())


async def network_interfaces(request: Request) -> JSONResponse:
    svc = _services(request)
    ifaces = svc.adapter.get_interfaces()
    async with svc.db.session() as db:
        for iface in ifaces:
            existing = await db.scalar(
                select(NetworkInterfaceRecord).where(NetworkInterfaceRecord.name == iface.name)
            )
            if existing:
                existing.status = iface.status
                existing.ipv4_addresses = iface.ipv4_addresses
                existing.ipv6_addresses = iface.ipv6_addresses
                existing.mac_address = iface.mac_address
                existing.mtu = iface.mtu
                existing.subnet_cidr = iface.subnet_cidr
                existing.is_loopback = iface.is_loopback
                existing.stats_available = iface.stats_available
                existing.source = iface.source
            else:
                db.add(NetworkInterfaceRecord(**iface.to_dict()))
        await db.commit()
    return JSONResponse({"interfaces": [i.to_dict() for i in ifaces]})


async def network_gateway(request: Request) -> JSONResponse:
    svc = _services(request)
    gw = svc.adapter.get_gateway()
    if gw.ip_address:
        probe = await icmp_ping_probe(gw.ip_address, count=1, timeout=1.2)
        gw.reachable = probe.success
    return JSONResponse(gw.to_dict())


async def network_dns(request: Request) -> JSONResponse:
    svc = _services(request)
    servers, source = svc.adapter.get_dns_servers()
    test_res = await dns_lookup_probe(
        svc.settings.dns_test_domain,
        resolver_ip=servers[0] if servers else None,
        timeout=2.0,
    )
    return JSONResponse(
        {
            "servers": servers,
            "source": source,
            "test_domain": svc.settings.dns_test_domain,
            "probe": test_res.to_dict(),
        }
    )


async def network_devices(request: Request) -> JSONResponse:
    svc = _services(request)
    status_filter = request.query_params.get("status")
    search = request.query_params.get("search")
    async with svc.db.session() as db:
        stmt = select(DiscoveredDevice).order_by(DiscoveredDevice.ip_address)
        if status_filter:
            stmt = stmt.where(DiscoveredDevice.status == status_filter.lower())
        rows = (await db.scalars(stmt)).all()
    items = []
    for d in rows:
        if search:
            q = search.lower()
            hay = " ".join(
                filter(None, [d.ip_address, d.mac_address, d.hostname, d.vendor, d.user_label])
            ).lower()
            if q not in hay:
                continue
        items.append(
            {
                "id": d.id,
                "ip_address": d.ip_address,
                "mac_address": d.mac_address,
                "hostname": d.hostname,
                "vendor": d.vendor,
                "interface_name": d.interface_name,
                "subnet_cidr": d.subnet_cidr,
                "status": d.status,
                "classification": d.classification,
                "is_gateway": d.is_gateway,
                "user_label": d.user_label,
                "open_ports": d.open_ports,
                "discovery_method": d.discovery_method,
                "first_seen": d.first_seen.isoformat() if d.first_seen else None,
                "last_seen": d.last_seen.isoformat() if d.last_seen else None,
            }
        )
    return JSONResponse({"devices": items, "count": len(items)})


async def update_device(request: Request) -> JSONResponse:
    svc = _services(request)
    device_id = int(request.path_params["device_id"])
    data = validate_payload(DeviceUpdateSchema(), await _json_body(request))
    async with svc.db.session() as db:
        dev = await db.scalar(select(DiscoveredDevice).where(DiscoveredDevice.id == device_id))
        if not dev:
            raise NotFoundError("Device not found.")
        if "user_label" in data:
            dev.user_label = data["user_label"]
        if "classification" in data:
            dev.classification = data["classification"]
        await db.commit()
        return JSONResponse(
            {
                "id": dev.id,
                "ip_address": dev.ip_address,
                "user_label": dev.user_label,
                "classification": dev.classification,
            }
        )


async def device_history(request: Request) -> JSONResponse:
    svc = _services(request)
    device_id = int(request.path_params["device_id"])
    async with svc.db.session() as db:
        dev = await db.scalar(select(DiscoveredDevice).where(DiscoveredDevice.id == device_id))
        if not dev:
            raise NotFoundError("Device not found.")
        rows = (
            await db.scalars(
                select(DeviceHistory)
                .where(DeviceHistory.ip_address == dev.ip_address)
                .order_by(desc(DeviceHistory.timestamp))
                .limit(100)
            )
        ).all()
        return JSONResponse(
            {
                "ip_address": dev.ip_address,
                "history": [
                    {
                        "id": h.id,
                        "event_type": h.event_type,
                        "details": h.details,
                        "timestamp": h.timestamp.isoformat() if h.timestamp else None,
                    }
                    for h in rows
                ],
            }
        )


async def discovery_start(request: Request) -> JSONResponse:
    svc = _services(request)
    data = validate_payload(DiscoveryStartSchema(), await _json_body(request))
    status = await svc.discovery.start(
        subnet_cidr=data.get("subnet_cidr"),
        interface_name=data.get("interface_name"),
    )
    return JSONResponse(status)


async def discovery_stop(request: Request) -> JSONResponse:
    svc = _services(request)
    return JSONResponse(await svc.discovery.stop())


async def discovery_status(request: Request) -> JSONResponse:
    svc = _services(request)
    return JSONResponse(svc.discovery.get_status())


async def probes_run(request: Request) -> JSONResponse:
    svc = _services(request)
    data = validate_payload(ProbeRunSchema(), await _json_body(request))
    ptype = data["probe_type"]
    target = data["target"]
    if ptype == "tcp":
        res = await tcp_connect_probe(target, data["port"], timeout=2.5)
    elif ptype == "dns":
        res = await dns_lookup_probe(target, resolver_ip=data.get("resolver_ip"), timeout=2.5)
    else:
        res = await icmp_ping_probe(target, count=2, timeout=2.0)

    async with svc.db.session() as db:
        db.add(
            NetworkEvent(
                event_type=f"{ptype}_probe",
                severity="informational" if res.success else "low",
                source="manual_diagnostic",
                target=res.target,
                success=res.success,
                latency_ms=res.latency_ms,
                metadata_json=res.details,
                message=f"Manual {ptype} probe to {res.target}: {'ok' if res.success else res.error}",
            )
        )
        await db.commit()
    return JSONResponse(res.to_dict())


async def monitoring_status(request: Request) -> JSONResponse:
    svc = _services(request)
    return JSONResponse(svc.monitoring.get_status())


async def monitoring_start(request: Request) -> JSONResponse:
    svc = _services(request)
    data = validate_payload(MonitoringStartSchema(), await _json_body(request))
    status = await svc.monitoring.start(
        interface_name=data.get("interface_name"),
        interval_seconds=data.get("interval_seconds"),
    )
    return JSONResponse(status)


async def monitoring_pause(request: Request) -> JSONResponse:
    svc = _services(request)
    return JSONResponse(await svc.monitoring.pause())


async def monitoring_resume(request: Request) -> JSONResponse:
    svc = _services(request)
    return JSONResponse(await svc.monitoring.resume())


async def monitoring_stop(request: Request) -> JSONResponse:
    svc = _services(request)
    return JSONResponse(await svc.monitoring.stop())


async def monitoring_traffic(request: Request) -> JSONResponse:
    svc = _services(request)
    limit = _int_param(request, "limit", default=120, min_val=1, max_val=500)
    samples = svc.monitoring.get_recent_samples(limit)
    if not samples:
        async with svc.db.session() as db:
            rows = (
                await db.scalars(
                    select(TrafficMeasurement)
                    .order_by(desc(TrafficMeasurement.timestamp))
                    .limit(limit)
                )
            ).all()
            samples = [
                {
                    "session_id": r.session_id,
                    "interface_name": r.interface_name,
                    "timestamp": r.timestamp.isoformat(),
                    "upload_bps": r.upload_bps,
                    "download_bps": r.download_bps,
                    "total_bytes_sent": r.total_bytes_sent,
                    "total_bytes_recv": r.total_bytes_recv,
                    "active_connections": r.active_connections,
                    "latency_ms": r.latency_ms,
                    "packet_loss_pct": r.packet_loss_pct,
                    "dns_resolution_ms": r.dns_resolution_ms,
                    "gateway_reachable": r.gateway_reachable,
                    "internet_reachable": r.internet_reachable,
                    "health_score": r.health_score,
                    "measurement_mode": r.measurement_mode,
                    "limitations": r.limitations,
                }
                for r in reversed(rows)
            ]
    return JSONResponse({"samples": samples, "count": len(samples)})


async def monitoring_metrics(request: Request) -> JSONResponse:
    svc = _services(request)
    samples = svc.monitoring.get_recent_samples(120)
    latest = samples[-1] if samples else None

    async with svc.db.session() as db:
        device_count = await db.scalar(select(func.count(DiscoveredDevice.id))) or 0
        online_devices = (
            await db.scalar(
                select(func.count(DiscoveredDevice.id)).where(DiscoveredDevice.status == "online")
            )
            or 0
        )
        open_alerts = (
            await db.scalar(
                select(func.count(SecurityAlert.id)).where(SecurityAlert.status != "resolved")
            )
            or 0
        )
        sev_rows = (
            await db.execute(
                select(SecurityAlert.severity, func.count(SecurityAlert.id))
                .where(SecurityAlert.status != "resolved")
                .group_by(SecurityAlert.severity)
            )
        ).all()

    severity_breakdown = {row[0]: row[1] for row in sev_rows}
    return JSONResponse(
        {
            "monitoring": svc.monitoring.get_status(),
            "latest_sample": latest,
            "devices_total": device_count,
            "devices_online": online_devices,
            "open_alerts": open_alerts,
            "severity_breakdown": severity_breakdown,
            "has_data": latest is not None,
        }
    )


async def list_events(request: Request) -> JSONResponse:
    svc = _services(request)
    limit = _int_param(request, "limit", default=100, min_val=1, max_val=300)
    async with svc.db.session() as db:
        rows = (
            await db.scalars(
                select(NetworkEvent).order_by(desc(NetworkEvent.timestamp)).limit(limit)
            )
        ).all()
        return JSONResponse(
            {
                "events": [
                    {
                        "id": e.id,
                        "event_type": e.event_type,
                        "severity": e.severity,
                        "source": e.source,
                        "target": e.target,
                        "success": e.success,
                        "latency_ms": e.latency_ms,
                        "metadata": e.metadata_json,
                        "message": e.message,
                        "timestamp": e.timestamp.isoformat() if e.timestamp else None,
                    }
                    for e in rows
                ]
            }
        )


async def list_alerts(request: Request) -> JSONResponse:
    svc = _services(request)
    alerts = await svc.alerts.list_alerts(
        severity=request.query_params.get("severity"),
        status=request.query_params.get("status"),
        search=request.query_params.get("search"),
        limit=_int_param(request, "limit", default=100, min_val=1, max_val=500),
    )
    return JSONResponse({"alerts": alerts, "count": len(alerts)})


async def get_alert(request: Request) -> JSONResponse:
    svc = _services(request)
    alert = await svc.alerts.get_alert(request.path_params["alert_id"])
    if not alert:
        raise NotFoundError("Alert not found.")
    return JSONResponse(alert)


async def read_alert(request: Request) -> JSONResponse:
    svc = _services(request)
    data = validate_payload(AlertReadSchema(), await _json_body(request))
    alert = await svc.alerts.mark_read(request.path_params["alert_id"], is_read=data["is_read"])
    if not alert:
        raise NotFoundError("Alert not found.")
    return JSONResponse(alert)


async def resolve_alert(request: Request) -> JSONResponse:
    svc = _services(request)
    data = validate_payload(AlertResolveSchema(), await _json_body(request))
    alert = await svc.alerts.resolve_alert(request.path_params["alert_id"], note=data.get("note"))
    if not alert:
        raise NotFoundError("Alert not found.")
    return JSONResponse(alert)


async def add_alert_note(request: Request) -> JSONResponse:
    svc = _services(request)
    data = validate_payload(AlertNoteSchema(), await _json_body(request))
    alert = await svc.alerts.add_note(
        request.path_params["alert_id"],
        note=data["note"],
        author=data.get("author", "analyst"),
    )
    if not alert:
        raise NotFoundError("Alert not found.")
    return JSONResponse(alert)


async def list_detection_rules(request: Request) -> JSONResponse:
    svc = _services(request)
    rules = await svc.detection.list_rules()
    return JSONResponse({"rules": rules})


async def update_detection_rule(request: Request) -> JSONResponse:
    svc = _services(request)
    data = validate_payload(DetectionRuleUpdateSchema(), await _json_body(request))
    updated = await svc.detection.update_rule(
        data["id"],
        enabled=data.get("enabled"),
        threshold=data.get("threshold"),
        severity=data.get("severity"),
        window_seconds=data.get("window_seconds"),
    )
    if not updated:
        raise NotFoundError("Detection rule not found.")
    return JSONResponse(updated)


async def evaluate_detection(request: Request) -> JSONResponse:
    svc = _services(request)
    findings = await svc.detection.evaluate()
    ingested = await svc.alerts.ingest_findings(findings)
    for item in ingested:
        if item.get("is_new"):
            await svc.broadcaster.broadcast("alert", item)
            await svc.telegram.notify_alert(item)
    return JSONResponse({"findings_count": len(findings), "alerts": ingested})


async def intel_ip(request: Request) -> JSONResponse:
    svc = _services(request)
    allow_ext = request.query_params.get("allow_external", "false").lower() == "true"
    res = await svc.intel.lookup_ip(request.path_params["ip"], allow_external=allow_ext)
    return JSONResponse(res)


async def intel_domain(request: Request) -> JSONResponse:
    svc = _services(request)
    allow_ext = request.query_params.get("allow_external", "false").lower() == "true"
    res = await svc.intel.lookup_domain(request.path_params["domain"], allow_external=allow_ext)
    return JSONResponse(res)


async def ai_analyze(request: Request) -> JSONResponse:
    svc = _services(request)
    data = validate_payload(AIAnalyzeSchema(), await _json_body(request))
    result = await svc.ai.analyze(
        task_type=data["task_type"],
        question=data["question"],
        context=data.get("context", {}),
        user_confirmed_external=data.get("user_confirmed_external", False),
    )
    return JSONResponse(result)


async def ai_history(request: Request) -> JSONResponse:
    svc = _services(request)
    return JSONResponse({"history": await svc.ai.get_history()})


async def telegram_test(request: Request) -> JSONResponse:
    svc = _services(request)
    return JSONResponse(await svc.telegram.send_test_notification())


async def list_reports(request: Request) -> JSONResponse:
    svc = _services(request)
    return JSONResponse({"reports": svc.reports.list_reports()})


async def export_report(request: Request) -> JSONResponse:
    svc = _services(request)
    data = validate_payload(ReportExportSchema(), await _json_body(request))
    res = await svc.reports.export_report(
        fmt=data["format"],
        include_traffic=data["include_traffic"],
        include_health=data["include_health"],
        include_devices=data["include_devices"],
        include_alerts=data["include_alerts"],
    )
    return JSONResponse(res)


async def download_report(request: Request) -> FileResponse:
    svc = _services(request)
    path = svc.reports.read_report_file(request.path_params["filename"])
    if not path.exists():
        raise NotFoundError("Report file not found.")
    return FileResponse(path, filename=path.name)


async def get_settings(request: Request) -> JSONResponse:
    svc = _services(request)
    return JSONResponse(svc.settings.to_public_dict())


async def update_settings(request: Request) -> JSONResponse:
    svc = _services(request)
    payload = await _json_body(request)
    try:
        svc.settings.apply_updates(payload)
    except (ValueError, TypeError, KeyError) as exc:
        raise ValidationError(f"Invalid settings payload: {exc}") from exc
    # Persist ONLY non-secret public settings to SQLite
    public_snapshot = svc.settings.to_public_dict()
    async with svc.db.session() as db:
        rec = await db.scalar(select(UserSettingRecord).where(UserSettingRecord.key == "runtime"))
        if rec:
            rec.value_json = public_snapshot
        else:
            db.add(UserSettingRecord(key="runtime", value_json=public_snapshot))
        await db.commit()
    return JSONResponse(public_snapshot)


async def backup_database(request: Request) -> JSONResponse:
    svc = _services(request)
    path = await svc.db.create_backup()
    return JSONResponse({"filename": path.name, "size_bytes": path.stat().st_size})


async def ws_live(websocket: WebSocket) -> None:
    svc = websocket.app.state.services
    if svc.settings.remote_access or not svc.settings.is_local_binding:
        auth_header = websocket.headers.get("authorization", "")
        token = (
            auth_header[7:].strip()
            if auth_header.lower().startswith("bearer ")
            else websocket.query_params.get("token", "")
        )
        if not verify_api_token(token, svc.settings.secrets.api_token):
            await websocket.close(code=1008)
            return
    await svc.broadcaster.connect_ws(websocket)
    try:
        await websocket.send_text(
            json.dumps(
                {
                    "type": "connected",
                    "data": {
                        "monitoring": svc.monitoring.get_status(),
                        "discovery": svc.discovery.get_status(),
                    },
                }
            )
        )
        while True:
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_text(json.dumps({"type": "pong"}))
    except WebSocketDisconnect:
        svc.broadcaster.disconnect_ws(websocket)
    except Exception:
        svc.broadcaster.disconnect_ws(websocket)


async def sse_stream(request: Request) -> StreamingResponse:
    svc = _services(request)
    queue = svc.broadcaster.register_sse()

    async def _gen():
        try:
            yield f"data: {json.dumps({'type': 'connected', 'data': svc.monitoring.get_status()})}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    item = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield f"data: {json.dumps(item, default=str)}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            svc.broadcaster.unregister_sse(queue)

    return StreamingResponse(_gen(), media_type="text/event-stream")


def build_routes() -> list[Route | WebSocketRoute]:
    return [
        Route("/api/health", health, methods=["GET"]),
        Route("/api/system/info", system_info, methods=["GET"]),
        Route("/api/network/interfaces", network_interfaces, methods=["GET"]),
        Route("/api/network/gateway", network_gateway, methods=["GET"]),
        Route("/api/network/dns", network_dns, methods=["GET"]),
        Route("/api/network/devices", network_devices, methods=["GET"]),
        Route("/api/network/devices/{device_id:int}", update_device, methods=["PATCH"]),
        Route("/api/network/devices/{device_id:int}/history", device_history, methods=["GET"]),
        Route("/api/network/discovery/start", discovery_start, methods=["POST"]),
        Route("/api/network/discovery/stop", discovery_stop, methods=["POST"]),
        Route("/api/network/discovery/status", discovery_status, methods=["GET"]),
        Route("/api/network/probes/run", probes_run, methods=["POST"]),
        Route("/api/monitoring/status", monitoring_status, methods=["GET"]),
        Route("/api/monitoring/start", monitoring_start, methods=["POST"]),
        Route("/api/monitoring/pause", monitoring_pause, methods=["POST"]),
        Route("/api/monitoring/resume", monitoring_resume, methods=["POST"]),
        Route("/api/monitoring/stop", monitoring_stop, methods=["POST"]),
        Route("/api/monitoring/traffic", monitoring_traffic, methods=["GET"]),
        Route("/api/monitoring/metrics", monitoring_metrics, methods=["GET"]),
        Route("/api/events", list_events, methods=["GET"]),
        Route("/api/alerts", list_alerts, methods=["GET"]),
        Route("/api/alerts/{alert_id:str}", get_alert, methods=["GET"]),
        Route("/api/alerts/{alert_id:str}/read", read_alert, methods=["POST"]),
        Route("/api/alerts/{alert_id:str}/resolve", resolve_alert, methods=["POST"]),
        Route("/api/alerts/{alert_id:str}/notes", add_alert_note, methods=["POST"]),
        Route("/api/detection/rules", list_detection_rules, methods=["GET"]),
        Route("/api/detection/rules", update_detection_rule, methods=["POST"]),
        Route("/api/detection/evaluate", evaluate_detection, methods=["POST"]),
        Route("/api/intelligence/ip/{ip:str}", intel_ip, methods=["GET"]),
        Route("/api/intelligence/domain/{domain:str}", intel_domain, methods=["GET"]),
        Route("/api/ai/analyze", ai_analyze, methods=["POST"]),
        Route("/api/ai/history", ai_history, methods=["GET"]),
        Route("/api/integrations/telegram/test", telegram_test, methods=["POST"]),
        Route("/api/reports", list_reports, methods=["GET"]),
        Route("/api/reports/export", export_report, methods=["POST"]),
        Route("/api/reports/download/{filename:str}", download_report, methods=["GET"]),
        Route("/api/settings", get_settings, methods=["GET"]),
        Route("/api/settings", update_settings, methods=["PUT"]),
        Route("/api/database/backup", backup_database, methods=["POST"]),
        Route("/api/stream", sse_stream, methods=["GET"]),
        WebSocketRoute("/ws/live", ws_live),
    ]
