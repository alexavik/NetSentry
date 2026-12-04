# NetSentry REST & Streaming API Reference

Base URL (local-first default): `http://127.0.0.1:8765`

When remote access is enabled (`NETSENTRY_REMOTE_ACCESS=true` or non-localhost bind), include `Authorization: Bearer <NETSENTRY_API_TOKEN>` on all `/api/*` requests (except `/api/health`) and `?token=<NETSENTRY_API_TOKEN>` (or header) on `/ws/live`.

## Endpoints

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Liveness and monitoring state |
| `GET` | `/api/system/info` | OS, architecture, permissions, and capability matrix |
| `GET` | `/api/network/interfaces` | Detected network interfaces |
| `GET` | `/api/network/gateway` | Default gateway (with `inferred` flag when applicable) |
| `GET` | `/api/network/dns` | Configured DNS servers and live lookup probe |
| `GET` | `/api/network/devices` | Discovered local device inventory (`?status=&search=`) |
| `PATCH` | `/api/network/devices/{device_id}` | Update custom label and classification |
| `GET` | `/api/network/devices/{device_id}/history` | Availability timeline for a device |
| `POST` | `/api/network/discovery/start` | Start authorized local subnet scan (`{"subnet_cidr": "..."}`) |
| `POST` | `/api/network/discovery/stop` | Stop active discovery scan |
| `GET` | `/api/network/discovery/status` | Discovery progress and limitations |
| `POST` | `/api/network/probes/run` | Run on-demand `tcp`, `dns`, or `ping` diagnostic probe |
| `GET` | `/api/monitoring/status` | Current monitoring session state |
| `POST` | `/api/monitoring/start` | Start monitoring (`{"interface_name": null, "interval_seconds": 5}`) |
| `POST` | `/api/monitoring/pause` | Pause active session |
| `POST` | `/api/monitoring/resume` | Resume paused session |
| `POST` | `/api/monitoring/stop` | Stop monitoring session |
| `GET` | `/api/monitoring/traffic` | Recent telemetry samples (`?limit=120`) |
| `GET` | `/api/monitoring/metrics` | Aggregated dashboard metrics and severity breakdown |
| `GET` | `/api/events` | Recorded network probe and inventory events |
| `GET` | `/api/alerts` | List security alerts (`?severity=&status=&search=`) |
| `GET` | `/api/alerts/{alert_id}` | Alert detail with investigation notes |
| `POST` | `/api/alerts/{alert_id}/read` | Mark alert read/unread |
| `POST` | `/api/alerts/{alert_id}/resolve` | Resolve alert with optional note |
| `POST` | `/api/alerts/{alert_id}/notes` | Append investigation note |
| `GET` | `/api/detection/rules` | List all 12 defensive detection rules |
| `POST` | `/api/detection/rules` | Update rule `enabled`, `threshold`, `severity`, `window_seconds` |
| `POST` | `/api/detection/evaluate` | Evaluate detection rules immediately |
| `GET` | `/api/intelligence/ip/{ip}` | IP intelligence (`?allow_external=false`) |
| `GET` | `/api/intelligence/domain/{domain}` | Domain intelligence (`?allow_external=false`) |
| `POST` | `/api/ai/analyze` | Advisory AI analysis (requires privacy consent when external) |
| `GET` | `/api/ai/history` | Recent AI analysis records |
| `POST` | `/api/integrations/telegram/test` | Send Telegram test notification |
| `GET` | `/api/reports` | List exported reports |
| `POST` | `/api/reports/export` | Export `json`, `csv`, or `html` report |
| `GET` | `/api/reports/download/{filename}` | Download report safely |
| `GET` | `/api/settings` | Public settings (secrets masked) |
| `PUT` | `/api/settings` | Update runtime settings |
| `POST` | `/api/database/backup` | Create SQLite WAL checkpoint backup |
| `GET` | `/api/stream` | Server-Sent Events (SSE) live stream |
| `WS` | `/ws/live` | WebSocket live sample, alert, and discovery stream |
