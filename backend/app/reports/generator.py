"""Report generation in JSON, CSV, and branded liquid-glass HTML."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
import json
from pathlib import Path
from typing import Any

from jinja2 import Environment, select_autoescape
from sqlalchemy import desc, select

from backend.app.config.settings import AppSettings
from backend.app.core.security import safe_resolve_path
from backend.app.database.engine import DatabaseManager
from backend.app.database.models import (
    DiscoveredDevice,
    MonitoringSession,
    SecurityAlert,
    TrafficMeasurement,
)

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>NetSentry Security & Monitoring Report</title>
  <style>
    body {
      margin: 0; padding: 32px; font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background: radial-gradient(circle at top left, #0f2547 0%, #070d1a 60%, #050811 100%);
      color: #e2e8f0; line-height: 1.5;
    }
    .container { max-width: 1080px; margin: 0 auto; }
    .glass {
      background: rgba(15, 23, 42, 0.72);
      border: 1px solid rgba(96, 165, 250, 0.22);
      border-radius: 16px; padding: 20px 24px; margin-bottom: 20px;
      box-shadow: 0 12px 32px rgba(0,0,0,0.35);
    }
    h1, h2 { margin-top: 0; color: #f8fafc; }
    .brand { color: #38bdf8; font-size: 13px; letter-spacing: 0.12em; text-transform: uppercase; font-weight: 700; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 14px; }
    .metric { background: rgba(30, 58, 138, 0.22); border: 1px solid rgba(56, 189, 248, 0.2); border-radius: 12px; padding: 14px; }
    .metric-label { font-size: 12px; color: #94a3b8; }
    .metric-val { font-size: 22px; font-weight: 700; color: #f8fafc; margin-top: 4px; }
    table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }
    th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid rgba(148, 163, 184, 0.16); }
    th { color: #93c5fd; font-weight: 600; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; text-transform: uppercase; }
    .sev-critical { background: rgba(239,68,68,0.2); color: #fca5a5; border: 1px solid rgba(239,68,68,0.4); }
    .sev-high { background: rgba(249,115,22,0.2); color: #fdba74; border: 1px solid rgba(249,115,22,0.4); }
    .sev-medium { background: rgba(234,179,8,0.2); color: #fde047; border: 1px solid rgba(234,179,8,0.4); }
    .sev-low { background: rgba(56,189,248,0.2); color: #7dd3fc; border: 1px solid rgba(56,189,248,0.4); }
    .sev-informational { background: rgba(148,163,184,0.2); color: #cbd5e1; }
    .muted { color: #94a3b8; font-size: 13px; }
  </style>
</head>
<body>
  <div class="container">
    <div class="glass">
      <div class="brand">911's LAB &bull; NetSentry Defensive Security Report</div>
      <h1>Network Visibility &amp; Incident Summary</h1>
      <p class="muted">Generated: {{ generated_at }} &bull; Interface: {{ interface_name }} &bull; Period: {{ period_label }}</p>
      <div class="grid">
        <div class="metric"><div class="metric-label">Samples Collected</div><div class="metric-val">{{ summary.sample_count }}</div></div>
        <div class="metric"><div class="metric-label">Avg Health Score</div><div class="metric-val">{{ summary.avg_health_score if summary.avg_health_score is not none else "N/A" }}</div></div>
        <div class="metric"><div class="metric-label">Avg Latency</div><div class="metric-val">{{ (summary.avg_latency_ms ~ " ms") if summary.avg_latency_ms is not none else "N/A" }}</div></div>
        <div class="metric"><div class="metric-label">Active Alerts</div><div class="metric-val">{{ summary.open_alerts }}</div></div>
        <div class="metric"><div class="metric-label">Known Devices</div><div class="metric-val">{{ summary.device_count }}</div></div>
      </div>
    </div>

    {% if sections.include_alerts %}
    <div class="glass">
      <h2>Security Alerts &amp; Evidence ({{ alerts|length }})</h2>
      {% if alerts %}
      <table>
        <thead><tr><th>Severity</th><th>Detection</th><th>Confidence</th><th>Explanation</th><th>Recommended Action</th></tr></thead>
        <tbody>
        {% for a in alerts %}
          <tr>
            <td><span class="badge sev-{{ a.severity }}">{{ a.severity }}</span></td>
            <td>{{ a.detection_name }}</td>
            <td>{{ (a.confidence * 100)|round|int }}% (Risk {{ a.risk_score }})</td>
            <td>{{ a.explanation }}</td>
            <td>{{ a.recommended_action }}</td>
          </tr>
        {% endfor %}
        </tbody>
      </table>
      {% else %}
      <p class="muted">No security alerts recorded for this period.</p>
      {% endif %}
    </div>
    {% endif %}

    {% if sections.include_devices %}
    <div class="glass">
      <h2>Device Inventory Summary ({{ devices|length }})</h2>
      {% if devices %}
      <table>
        <thead><tr><th>IP Address</th><th>Hostname</th><th>MAC</th><th>Vendor</th><th>Status</th><th>Classification</th></tr></thead>
        <tbody>
        {% for d in devices %}
          <tr>
            <td>{{ d.ip_address }}</td>
            <td>{{ d.hostname or "-" }}</td>
            <td>{{ d.mac_address or "-" }}</td>
            <td>{{ d.vendor or "-" }}</td>
            <td>{{ d.status }}</td>
            <td>{{ d.classification }}</td>
          </tr>
        {% endfor %}
        </tbody>
      </table>
      {% else %}
      <p class="muted">No discovered devices recorded yet.</p>
      {% endif %}
    </div>
    {% endif %}

    {% if sections.include_traffic %}
    <div class="glass">
      <h2>Recent Telemetry Measurements ({{ measurements|length }})</h2>
      {% if measurements %}
      <table>
        <thead><tr><th>Timestamp</th><th>Health</th><th>Latency (ms)</th><th>DNS (ms)</th><th>Upload (bps)</th><th>Download (bps)</th><th>Mode</th></tr></thead>
        <tbody>
        {% for m in measurements[:30] %}
          <tr>
            <td>{{ m.timestamp }}</td>
            <td>{{ m.health_score }}</td>
            <td>{{ m.latency_ms if m.latency_ms is not none else "N/A" }}</td>
            <td>{{ m.dns_resolution_ms if m.dns_resolution_ms is not none else "N/A" }}</td>
            <td>{{ m.upload_bps if m.upload_bps is not none else "Unavailable" }}</td>
            <td>{{ m.download_bps if m.download_bps is not none else "Unavailable" }}</td>
            <td>{{ m.measurement_mode }}</td>
          </tr>
        {% endfor %}
        </tbody>
      </table>
      {% else %}
      <p class="muted">No traffic measurements recorded yet.</p>
      {% endif %}
    </div>
    {% endif %}
  </div>
</body>
</html>
"""


class ReportGenerator:
    """Generates and lists JSON, CSV, and HTML reports safely inside reports_dir."""

    def __init__(self, settings: AppSettings, db: DatabaseManager) -> None:
        self.settings = settings
        self.db = db
        self.jinja = Environment(autoescape=select_autoescape(["html", "xml"]))

    async def build_payload(
        self,
        *,
        include_traffic: bool = True,
        include_health: bool = True,
        include_devices: bool = True,
        include_alerts: bool = True,
    ) -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        async with self.db.session() as db:
            sessions = (
                await db.scalars(
                    select(MonitoringSession).order_by(desc(MonitoringSession.started_at)).limit(5)
                )
            ).all()
            measurements = (
                await db.scalars(
                    select(TrafficMeasurement).order_by(desc(TrafficMeasurement.timestamp)).limit(200)
                )
            ).all()
            devices = (await db.scalars(select(DiscoveredDevice).order_by(DiscoveredDevice.ip_address))).all()
            alerts = (
                await db.scalars(select(SecurityAlert).order_by(desc(SecurityAlert.last_seen)).limit(200))
            ).all()

        health_vals = [m.health_score for m in measurements]
        lat_vals = [m.latency_ms for m in measurements if m.latency_ms is not None]

        latest_sess = sessions[0] if sessions else None
        period_label = (
            f"{latest_sess.started_at.isoformat()} -> {latest_sess.ended_at.isoformat() if latest_sess.ended_at else 'active'}"
            if latest_sess
            else "All recorded telemetry"
        )

        payload: dict[str, Any] = {
            "generated_at": now.isoformat(),
            "organization": self.settings.organization,
            "product": self.settings.app_name,
            "interface_name": latest_sess.interface_name if latest_sess else "all",
            "period_label": period_label,
            "sections": {
                "include_traffic": include_traffic,
                "include_health": include_health,
                "include_devices": include_devices,
                "include_alerts": include_alerts,
            },
            "summary": {
                "sample_count": len(measurements),
                "avg_health_score": round(sum(health_vals) / len(health_vals), 1) if health_vals else None,
                "avg_latency_ms": round(sum(lat_vals) / len(lat_vals), 2) if lat_vals else None,
                "device_count": len(devices),
                "open_alerts": sum(1 for a in alerts if a.status != "resolved"),
            },
            "measurements": (
                [
                    {
                        "timestamp": m.timestamp.isoformat(),
                        "interface_name": m.interface_name,
                        "upload_bps": m.upload_bps,
                        "download_bps": m.download_bps,
                        "latency_ms": m.latency_ms,
                        "packet_loss_pct": m.packet_loss_pct,
                        "dns_resolution_ms": m.dns_resolution_ms,
                        "health_score": m.health_score,
                        "measurement_mode": m.measurement_mode,
                        "limitations": m.limitations,
                    }
                    for m in measurements
                ]
                if (include_traffic or include_health)
                else []
            ),
            "devices": (
                [
                    {
                        "ip_address": d.ip_address,
                        "mac_address": d.mac_address,
                        "hostname": d.hostname,
                        "vendor": d.vendor,
                        "status": d.status,
                        "classification": d.classification,
                        "first_seen": d.first_seen.isoformat() if d.first_seen else None,
                        "last_seen": d.last_seen.isoformat() if d.last_seen else None,
                    }
                    for d in devices
                ]
                if include_devices
                else []
            ),
            "alerts": (
                [
                    {
                        "id": a.id,
                        "rule_id": a.rule_id,
                        "detection_name": a.detection_name,
                        "severity": a.severity,
                        "risk_score": a.risk_score,
                        "confidence": a.confidence,
                        "status": a.status,
                        "evidence_source": a.evidence_source,
                        "explanation": a.explanation,
                        "recommended_action": a.recommended_action,
                        "metadata": a.metadata_json,
                        "timestamp": a.timestamp.isoformat() if a.timestamp else None,
                    }
                    for a in alerts
                ]
                if include_alerts
                else []
            ),
        }
        return payload

    async def export_report(
        self,
        fmt: str = "json",
        *,
        include_traffic: bool = True,
        include_health: bool = True,
        include_devices: bool = True,
        include_alerts: bool = True,
    ) -> dict[str, Any]:
        fmt_clean = fmt.strip().lower()
        if fmt_clean not in {"json", "csv", "html"}:
            raise ValueError("Unsupported report format; choose json, csv, or html.")

        payload = await self.build_payload(
            include_traffic=include_traffic,
            include_health=include_health,
            include_devices=include_devices,
            include_alerts=include_alerts,
        )
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        filename = f"netsentry-report-{ts}.{fmt_clean}"
        out_path = safe_resolve_path(self.settings.reports_dir, filename)

        if fmt_clean == "json":
            content = json.dumps(payload, indent=2)
            out_path.write_text(content, encoding="utf-8")
        elif fmt_clean == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["section", "timestamp", "identifier", "status_or_severity", "metric_or_detail"])
            for a in payload["alerts"]:
                writer.writerow(["alert", a["timestamp"], a["detection_name"], a["severity"], a["explanation"]])
            for d in payload["devices"]:
                writer.writerow(["device", d["last_seen"], d["ip_address"], d["status"], d["hostname"] or ""])
            for m in payload["measurements"]:
                writer.writerow(["measurement", m["timestamp"], m["interface_name"], m["health_score"], m["latency_ms"]])
            content = buf.getvalue()
            out_path.write_text(content, encoding="utf-8")
        else:
            tmpl = self.jinja.from_string(HTML_TEMPLATE)
            content = tmpl.render(**payload)
            out_path.write_text(content, encoding="utf-8")

        return {
            "filename": filename,
            "format": fmt_clean,
            "size_bytes": out_path.stat().st_size,
            "created_at": payload["generated_at"],
            "path": str(out_path),
        }

    def list_reports(self) -> list[dict[str, Any]]:
        self.settings.reports_dir.mkdir(parents=True, exist_ok=True)
        items: list[dict[str, Any]] = []
        for entry in sorted(self.settings.reports_dir.iterdir(), reverse=True):
            if entry.is_file() and entry.suffix in {".json", ".csv", ".html"}:
                st = entry.stat()
                items.append(
                    {
                        "filename": entry.name,
                        "format": entry.suffix.lstrip("."),
                        "size_bytes": st.st_size,
                        "created_at": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
                    }
                )
        return items

    def read_report_file(self, filename: str) -> Path:
        return safe_resolve_path(self.settings.reports_dir, filename)
