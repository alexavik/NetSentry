<p align="center">
  <img src="assets/netsentry-banner.svg" alt="NetSentry Banner — 911's LAB" width="100%" />
</p>

<p align="center">
  <img src="assets/netsentry-logo.svg" alt="NetSentry Logo" width="76" />
</p>

<h1 align="center">NetSentry</h1>
<p align="center">
  <strong>See Your Network. Understand Every Threat.</strong><br/>
  Cross-Platform, AI-Assisted Network Monitoring, Visibility &amp; Defensive Threat Detection Platform by <strong>911's LAB</strong>
</p>

---

## 1. Overview

**NetSentry** is a local-first, defensive cybersecurity monitoring and network visibility platform engineered to run smoothly on **Android Termux (ARM64 non-root)**, **Linux**, and **Windows 10/11**. It pairs an asynchronous Python telemetry backend and standalone CLI with a responsive liquid-glass React dashboard.

NetSentry never fabricates live metrics. When an operating system or sandbox restricts low-level telemetry (such as `/proc/net/dev` or netlink sockets on non-root Android), NetSentry automatically switches to permitted diagnostic fallbacks and transparently reports its capability boundaries.

---

## 2. Core Features

- **Network Visibility & Authorized Local Discovery**: Interface enumeration, IPv4/IPv6 & subnet inspection, default gateway & DNS resolver detection, and rate-limited local RFC1918 subnet discovery with new/disappeared device tracking.
- **Live Network Monitoring**: Background asyncio worker with start/pause/resume/stop controls, bounded ring buffers, TCP/ICMP/DNS latency & packet-loss probes, interface byte counters where permitted, and live WebSocket/SSE streaming.
- **Device Inventory**: Search, filtering, custom labels, classifications (`unknown`, `trusted`, `gateway`, `infrastructure`, `watch`), availability history, and JSON export. Unknown devices are never treated as malicious without evidence.
- **12 Explainable Defensive Detection Rules**: Configurable thresholds, separate risk (`0-100`) and confidence (`0-100%`) values, evidence metadata, and recommended defensive actions. Independent of AI.
- **Incident & Alert Management**: Alert deduplication, severity/status filtering, read/unread tracking, investigation notes, evidence inspection, and optional rate-limited Telegram notifications.
- **Optional IP & Domain Intelligence**: Local DNS structural analysis plus optional AbuseIPDB, VirusTotal, AlienVault OTX, and URLhaus adapters with caching, local-only mode, and strict private-IP protection. Unavailable providers are reported as `unknown`, never `clean`.
- **Optional AI Security Assistant**: OpenAI-compatible & OpenRouter-compatible advisory analyst with telemetry sanitization, prompt-injection filtering, and explicit privacy confirmation before external calls.
- **Reporting & Database Management**: Export JSON, CSV, or branded liquid-glass HTML reports; SQLite WAL storage with schema versioning, retention cleanup, and one-click backups.
- **Liquid-Glass UI**: Deep-navy translucent glass dashboard with 13 reusable glass components, interactive local topology map, charts, and a mobile-first responsive layout.

---

## 3. Architecture

```mermaid
flowchart TD
    UI["React + Vite Liquid-Glass Dashboard"] -->|REST + WebSocket/SSE| API["Starlette ASGI Backend (127.0.0.1:8765)"]
    CLI["netsentry CLI (Click + Rich)"] --> Core["ServiceContainer"]
    API --> Core
    Core --> Plat["PlatformAdapter (Termux / Linux / Windows)"]
    Core --> Mon["MonitoringEngine"]
    Core --> Disc["DiscoveryManager"]
    Core --> Det["DetectionEngine (12 Rules)"]
    Core --> Alerts["AlertManager + Telegram"]
    Core --> Intel["ThreatIntelManager"]
    Core --> AI["AISecurityAssistant"]
    Core --> DB["SQLite WAL Database"]
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for full details.

---

## 4. Technology Stack

- **Backend**: Python 3.11+ (`starlette`, `uvicorn`, `sqlalchemy`, `marshmallow`, `httpx`, `click`, `rich`, `jinja2`, `websockets`, plus `psutil` on non-Android platforms)
- **Database**: SQLite (WAL mode, indexed queries, schema versioning)
- **Frontend**: React 19, TypeScript, Vite 6, Tailwind CSS v4, Lucide Icons, Recharts
- **Testing**: `pytest`, `pytest-asyncio`, `vitest`, `@testing-library/react`

---

## 5. Installation

### Android Termux (Non-Root, ARM64)

```bash
# Ensure Python 3, Node.js, and pnpm are installed in Termux:
# pkg install python nodejs-lts pnpm git

git clone https://github.com/alexavik/NetSentry.git
cd NetSentry

python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/pip install --no-deps -e .

cd frontend && pnpm install && pnpm build && cd ..
```

### Linux (Ubuntu / Debian / Arch / Fedora)

```bash
git clone https://github.com/alexavik/NetSentry.git
cd NetSentry

python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/pip install --no-deps -e .

cd frontend && pnpm install && pnpm build && cd ..
```

### Windows 10 / 11 (PowerShell)

```powershell
git clone https://github.com/alexavik/NetSentry.git
cd NetSentry

python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\pip install --no-deps -e .

cd frontend
pnpm install
pnpm build
cd ..
```

---

## 6. CLI Usage

```bash
.venv/bin/netsentry doctor               # Check OS capabilities & permissions
.venv/bin/netsentry interfaces           # List network interfaces
.venv/bin/netsentry network info         # Show gateway & DNS resolvers
.venv/bin/netsentry network discover --subnet 192.168.1.0/24
.venv/bin/netsentry monitor start --interval 5 --duration 15
.venv/bin/netsentry monitor status
.venv/bin/netsentry devices
.venv/bin/netsentry threats
.venv/bin/netsentry alerts
.venv/bin/netsentry report --format html
.venv/bin/netsentry config show
.venv/bin/netsentry dashboard            # Start server & UI on http://127.0.0.1:8765
```

Every data command supports `--json` for machine-readable output.

---

## 7. Dashboard Usage

1. Run `.venv/bin/netsentry dashboard` and open `http://127.0.0.1:8765`.
2. Navigate across all 13 pages: **Overview**, **Network Visibility**, **Live Monitoring**, **Device Inventory**, **Network Topology**, **Threat Detection**, **Incident Center**, **IP Intelligence**, **AI Assistant**, **Reports**, **Integrations**, **Settings**, and **System Diagnostics**.
3. Use **Start Monitoring** to begin real-time telemetry collection and **Authorized Local Network Discovery** on your own local subnet.

---

## 8. Configuration & Optional Integrations

Copy `.env.example` to `.env` (never commit `.env`):

- **AI Security Assistant**: Set `NETSENTRY_AI_ENABLED=true`, `NETSENTRY_AI_ENDPOINT` (OpenRouter or OpenAI-compatible URL), `NETSENTRY_AI_API_KEY`, and `NETSENTRY_AI_MODEL`.
- **Threat Intelligence**: Disable strict local-only mode when desired and configure `NETSENTRY_ABUSEIPDB_API_KEY`, `NETSENTRY_VIRUSTOTAL_API_KEY`, `NETSENTRY_OTX_API_KEY`, or `NETSENTRY_URLHAUS_AUTH_KEY`.
- **Telegram Alerts**: Set `NETSENTRY_TELEGRAM_ENABLED=true`, `NETSENTRY_TELEGRAM_BOT_TOKEN`, and `NETSENTRY_TELEGRAM_CHAT_ID`.

Secrets configured at runtime or via environment variables are kept in memory only, masked in UI/API responses, and scrubbed from logs.

---

## 9. Privacy, Security & Platform Limitations

- **Default Local Binding**: Binds to `127.0.0.1`. Remote binding (`NETSENTRY_REMOTE_ACCESS=true`) enforces `NETSENTRY_API_TOKEN` (>= 16 chars) across HTTP `/api/*` and WebSocket `/ws/live`.
- **Defensive Scope Only**: Subnet discovery blocks arbitrary public IP ranges (`403 security_scope_error`). No packet injection, ARP spoofing, exploitation, or automated firewall changes.
- **Termux Non-Root Limitations**: Android SELinux blocks `/proc/net/dev`, `/proc/net/tcp`, `/proc/net/arp`, `/proc/net/route`, and netlink sockets without root. NetSentry uses `ifconfig`, `$PREFIX/etc/resolv.conf`, `ping`, and asyncio TCP/UDP probes, and clearly labels unavailable metrics. See [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

---

## 10. API Documentation & Testing

- Full REST & WebSocket reference: [docs/API.md](docs/API.md)
- Run backend tests:
  ```bash
  .venv/bin/pytest -v
  ```
- Run frontend tests & build:
  ```bash
  cd frontend && pnpm lint && pnpm test && pnpm build
  ```

---

## 11. Troubleshooting

- **`psutil` or `pydantic-core` fails on Termux**: NetSentry's `requirements.txt` automatically excludes `psutil` on Android (`sys_platform != 'android'`) and uses a pure-Python ASGI core (`starlette` + `marshmallow`), avoiding Rust/C builds.
- **No traffic byte counters on Android**: Expected on non-root Android due to SELinux restrictions on `/proc/net/dev`; probe latency, packet loss, and DNS timings still operate normally.

---

## 12. Roadmap

- Optional desktop system tray launcher for Windows/Linux
- Extended OUI vendor database updates
- Custom user-authored detection rule expressions

---

## 13. Contributing & License

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [SECURITY.md](SECURITY.md).

Licensed under the [MIT License](LICENSE) — © 2026 **911's LAB**.
