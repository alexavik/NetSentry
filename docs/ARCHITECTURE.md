# NetSentry Architecture

```mermaid
flowchart TD
    UI["React + Vite Liquid-Glass Dashboard"] -->|REST + WebSocket/SSE| API["Starlette ASGI Backend (127.0.0.1:8765)"]
    CLI["netsentry CLI (Click + Rich)"] --> Core["ServiceContainer"]
    API --> Core
    Core --> Plat["PlatformAdapter (Termux / Linux / Windows)"]
    Core --> Mon["MonitoringEngine (Async Probes + Counters)"]
    Core --> Disc["DiscoveryManager (Bounded RFC1918 Scanner)"]
    Core --> Det["DetectionEngine (12 Explainable Rules)"]
    Core --> Alerts["AlertManager + Optional Telegram"]
    Core --> Intel["ThreatIntelManager (Local DNS + Optional APIs)"]
    Core --> AI["AISecurityAssistant (Sanitizer + OpenAI/OpenRouter)"]
    Core --> DB["SQLite WAL Database (13 Tables + Schema Versioning)"]
```

## Key Design Decisions

1. **Zero-Native-Build Python Core**: On Termux Android Python 3.14, `psutil` (`platform android is not supported`) and `pydantic-core`/`greenlet` (requiring Rust/C builds) fail to build without extra toolchains. NetSentry uses pure-Python `starlette`, `uvicorn`, `marshmallow`, `sqlalchemy` (with a single-thread async facade over stdlib `sqlite3`), `click`, `rich`, `httpx`, and `jinja2` so installation works reliably across Android Termux, Linux, and Windows, while `psutil` is conditionally enabled via `sys_platform != 'android'`.
2. **Honest Telemetry & Graceful Fallbacks**: Every `PlatformAdapter` reports explicit `CapabilityItem` records (`full`, `limited`, `unavailable`) and never fabricates bandwidth or socket counts when the OS restricts access.
3. **Local-First Security**: Default binding is `127.0.0.1`. Remote binding enforces a Bearer API token on both HTTP `/api/*` and WebSocket `/ws/live`, plus strict CORS allowlists.
