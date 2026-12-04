# Changelog

## [1.0.0] — 2026-12-03

### Added
- Cross-platform network telemetry adapters for **Android Termux (non-root)**, **Linux**, and **Windows 10/11**.
- Asynchronous monitoring engine with start/pause/resume/stop controls, bounded ring buffers, TCP/ICMP/DNS diagnostic probes, and honest limitation reporting.
- Authorized local subnet discovery scanner with strict RFC1918/local CIDR validation, conservative rate limiting, and new/disappeared device tracking.
- Modular deterministic detection engine implementing 12 explainable defensive rules with separate risk and confidence scoring.
- Alert & incident management with deduplication, severity filtering, investigation notes, resolution tracking, and optional rate-limited Telegram notifications.
- Optional Threat Intelligence adapters (Local DNS, AbuseIPDB, VirusTotal, AlienVault OTX, URLhaus) with caching, local-only mode, and private-IP protection.
- Optional OpenAI/OpenRouter-compatible advisory AI Security Assistant with telemetry sanitization and prompt-injection filtering.
- Liquid-glass React + TypeScript + Tailwind CSS dashboard featuring 13 reusable glass components and 13 functional pages.
- Standalone `netsentry` CLI (`doctor`, `interfaces`, `network`, `monitor`, `devices`, `alerts`, `threats`, `report`, `dashboard`, `config`).
- JSON, CSV, and branded HTML report generator plus SQLite WAL persistence, retention cleanup, and backup export.
