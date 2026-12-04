"""Application settings, environment loading, and safe secret management."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
from typing import Any

from backend.app.core.exceptions import ValidationError
from backend.app.core.security import mask_secret, validate_http_url

PROJECT_ROOT = Path(__file__).resolve().parents[3]


def _parse_bool(value: str | bool | None, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class HealthTarget:
    name: str
    host: str
    port: int = 53
    kind: str = "tcp"


@dataclass
class RuntimeSecrets:
    """In-memory only secrets container (never serialized in plaintext to SQLite or API)."""

    api_token: str = ""
    ai_api_key: str = ""
    abuseipdb_api_key: str = ""
    virustotal_api_key: str = ""
    otx_api_key: str = ""
    urlhaus_auth_key: str = ""
    telegram_bot_token: str = ""


@dataclass
class AppSettings:
    app_name: str = "NetSentry"
    organization: str = "911's LAB"
    version: str = "1.0.0"

    host: str = "127.0.0.1"
    port: int = 8765
    remote_access: bool = False
    allowed_origins: list[str] = field(
        default_factory=lambda: [
            "http://127.0.0.1:5173",
            "http://localhost:5173",
            "http://127.0.0.1:8765",
            "http://localhost:8765",
        ]
    )

    data_dir: Path = PROJECT_ROOT / "data"
    log_dir: Path = PROJECT_ROOT / "logs"
    reports_dir: Path = PROJECT_ROOT / "reports"
    db_url: str = ""

    # Monitoring
    monitor_interval_seconds: int = 5
    history_limit: int = 500
    retention_days: int = 30
    dns_test_domain: str = "example.com"
    health_targets: list[HealthTarget] = field(
        default_factory=lambda: [
            HealthTarget(name="Cloudflare DNS", host="1.1.1.1", port=53, kind="dns_tcp"),
            HealthTarget(name="Google DNS", host="8.8.8.8", port=53, kind="dns_tcp"),
        ]
    )

    # Discovery
    discovery_rate_limit_ms: int = 40
    discovery_connect_timeout_sec: float = 0.6
    discovery_max_hosts: int = 256
    discovery_probe_ports: list[int] = field(default_factory=lambda: [22, 53, 80, 443, 8080])

    # Threat Intelligence
    local_only_mode: bool = True

    # AI Assistant
    ai_enabled: bool = False
    ai_endpoint: str = "https://openrouter.ai/api/v1/chat/completions"
    ai_model: str = "openai/gpt-4o-mini"
    ai_temperature: float = 0.2
    ai_max_tokens: int = 700
    ai_timeout_sec: int = 25
    ai_sanitize_ips: bool = True

    # Telegram
    telegram_enabled: bool = False
    telegram_chat_id: str = ""
    telegram_min_severity: str = "high"
    telegram_include_sensitive: bool = False
    telegram_cooldown_seconds: int = 120

    # Detection thresholds
    threshold_failed_conn_count: int = 5
    threshold_burst_conn_count: int = 80
    threshold_dns_failure_count: int = 4
    threshold_latency_spike_ms: float = 250.0
    blocked_destinations: list[str] = field(default_factory=list)

    secrets: RuntimeSecrets = field(default_factory=RuntimeSecrets)

    def __post_init__(self) -> None:
        self.data_dir = Path(self.data_dir)
        self.log_dir = Path(self.log_dir)
        self.reports_dir = Path(self.reports_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        if not self.db_url:
            self.db_url = f"sqlite:///{(self.data_dir / 'netsentry.db').as_posix()}"

    @property
    def is_local_binding(self) -> bool:
        return self.host in {"127.0.0.1", "localhost", "::1"}

    def validate_security_posture(self) -> None:
        if not self.is_local_binding or self.remote_access:
            if not self.secrets.api_token or len(self.secrets.api_token) < 16:
                raise ValidationError(
                    "Remote access or non-localhost binding requires NETSENTRY_API_TOKEN (>= 16 characters)."
                )

    def to_public_dict(self) -> dict[str, Any]:
        """Return settings safe for UI/API responses (all secrets masked)."""
        return {
            "app_name": self.app_name,
            "organization": self.organization,
            "version": self.version,
            "network_binding": {
                "host": self.host,
                "port": self.port,
                "remote_access": self.remote_access,
                "api_token_configured": bool(self.secrets.api_token),
                "allowed_origins": self.allowed_origins,
            },
            "monitoring": {
                "interval_seconds": self.monitor_interval_seconds,
                "history_limit": self.history_limit,
                "retention_days": self.retention_days,
                "dns_test_domain": self.dns_test_domain,
                "health_targets": [
                    {"name": t.name, "host": t.host, "port": t.port, "kind": t.kind}
                    for t in self.health_targets
                ],
            },
            "discovery": {
                "rate_limit_ms": self.discovery_rate_limit_ms,
                "connect_timeout_sec": self.discovery_connect_timeout_sec,
                "max_hosts": self.discovery_max_hosts,
                "probe_ports": self.discovery_probe_ports,
            },
            "security": {
                "local_only_mode": self.local_only_mode,
                "blocked_destinations": self.blocked_destinations,
            },
            "detection_thresholds": {
                "failed_conn_count": self.threshold_failed_conn_count,
                "burst_conn_count": self.threshold_burst_conn_count,
                "dns_failure_count": self.threshold_dns_failure_count,
                "latency_spike_ms": self.threshold_latency_spike_ms,
            },
            "ai": {
                "enabled": self.ai_enabled,
                "endpoint": self.ai_endpoint,
                "model": self.ai_model,
                "temperature": self.ai_temperature,
                "max_tokens": self.ai_max_tokens,
                "timeout_sec": self.ai_timeout_sec,
                "sanitize_ips": self.ai_sanitize_ips,
                "api_key_configured": bool(self.secrets.ai_api_key),
                "api_key_hint": mask_secret(self.secrets.ai_api_key),
            },
            "intelligence_providers": {
                "abuseipdb": {
                    "configured": bool(self.secrets.abuseipdb_api_key),
                    "hint": mask_secret(self.secrets.abuseipdb_api_key),
                },
                "virustotal": {
                    "configured": bool(self.secrets.virustotal_api_key),
                    "hint": mask_secret(self.secrets.virustotal_api_key),
                },
                "otx": {
                    "configured": bool(self.secrets.otx_api_key),
                    "hint": mask_secret(self.secrets.otx_api_key),
                },
                "urlhaus": {
                    "configured": bool(self.secrets.urlhaus_auth_key),
                    "hint": mask_secret(self.secrets.urlhaus_auth_key),
                },
            },
            "telegram": {
                "enabled": self.telegram_enabled,
                "chat_id_configured": bool(self.telegram_chat_id),
                "chat_id_hint": mask_secret(self.telegram_chat_id),
                "bot_token_configured": bool(self.secrets.telegram_bot_token),
                "bot_token_hint": mask_secret(self.secrets.telegram_bot_token),
                "min_severity": self.telegram_min_severity,
                "include_sensitive": self.telegram_include_sensitive,
                "cooldown_seconds": self.telegram_cooldown_seconds,
            },
        }

    def apply_updates(self, payload: dict[str, Any]) -> None:
        """Apply validated runtime updates (never writing secrets to SQLite)."""
        if "monitoring" in payload:
            m = payload["monitoring"]
            if "interval_seconds" in m:
                val = int(m["interval_seconds"])
                if not 1 <= val <= 3600:
                    raise ValidationError("interval_seconds must be between 1 and 3600.")
                self.monitor_interval_seconds = val
            if "retention_days" in m:
                val = int(m["retention_days"])
                if not 1 <= val <= 365:
                    raise ValidationError("retention_days must be between 1 and 365.")
                self.retention_days = val
            if "dns_test_domain" in m:
                self.dns_test_domain = str(m["dns_test_domain"]).strip()
            if "health_targets" in m:
                targets = []
                for item in m["health_targets"][:10]:
                    targets.append(
                        HealthTarget(
                            name=str(item.get("name", item["host"]))[:64],
                            host=str(item["host"]).strip(),
                            port=int(item.get("port", 53)),
                            kind=str(item.get("kind", "tcp")),
                        )
                    )
                if targets:
                    self.health_targets = targets

        if "discovery" in payload:
            d = payload["discovery"]
            if "rate_limit_ms" in d:
                val = int(d["rate_limit_ms"])
                if not 10 <= val <= 2000:
                    raise ValidationError("rate_limit_ms must be between 10 and 2000.")
                self.discovery_rate_limit_ms = val
            if "connect_timeout_sec" in d:
                val = float(d["connect_timeout_sec"])
                if not 0.1 <= val <= 5.0:
                    raise ValidationError("connect_timeout_sec must be between 0.1 and 5.0.")
                self.discovery_connect_timeout_sec = val

        if "security" in payload:
            s = payload["security"]
            if "local_only_mode" in s:
                self.local_only_mode = bool(s["local_only_mode"])
            if "blocked_destinations" in s:
                self.blocked_destinations = [
                    str(x).strip() for x in s["blocked_destinations"][:100] if str(x).strip()
                ]

        if "detection_thresholds" in payload:
            dt = payload["detection_thresholds"]
            if "failed_conn_count" in dt:
                self.threshold_failed_conn_count = max(1, int(dt["failed_conn_count"]))
            if "burst_conn_count" in dt:
                self.threshold_burst_conn_count = max(5, int(dt["burst_conn_count"]))
            if "dns_failure_count" in dt:
                self.threshold_dns_failure_count = max(1, int(dt["dns_failure_count"]))
            if "latency_spike_ms" in dt:
                self.threshold_latency_spike_ms = max(20.0, float(dt["latency_spike_ms"]))

        if "ai" in payload:
            ai = payload["ai"]
            if "enabled" in ai:
                self.ai_enabled = bool(ai["enabled"])
            if "endpoint" in ai:
                self.ai_endpoint = validate_http_url(str(ai["endpoint"]))
            if "model" in ai:
                self.ai_model = str(ai["model"]).strip()[:128]
            if "temperature" in ai:
                val = float(ai["temperature"])
                if not 0.0 <= val <= 1.5:
                    raise ValidationError("AI temperature must be between 0.0 and 1.5.")
                self.ai_temperature = val
            if "max_tokens" in ai:
                val = int(ai["max_tokens"])
                if not 64 <= val <= 4096:
                    raise ValidationError("AI max_tokens must be between 64 and 4096.")
                self.ai_max_tokens = val
            if "timeout_sec" in ai:
                self.ai_timeout_sec = max(5, min(120, int(ai["timeout_sec"])))
            if "sanitize_ips" in ai:
                self.ai_sanitize_ips = bool(ai["sanitize_ips"])
            if ai.get("api_key"):
                self.secrets.ai_api_key = str(ai["api_key"]).strip()

        if "intelligence_providers" in payload:
            ip_cfg = payload["intelligence_providers"]
            if "abuseipdb_api_key" in ip_cfg and ip_cfg["abuseipdb_api_key"]:
                self.secrets.abuseipdb_api_key = str(ip_cfg["abuseipdb_api_key"]).strip()
            if "virustotal_api_key" in ip_cfg and ip_cfg["virustotal_api_key"]:
                self.secrets.virustotal_api_key = str(ip_cfg["virustotal_api_key"]).strip()
            if "otx_api_key" in ip_cfg and ip_cfg["otx_api_key"]:
                self.secrets.otx_api_key = str(ip_cfg["otx_api_key"]).strip()
            if "urlhaus_auth_key" in ip_cfg and ip_cfg["urlhaus_auth_key"]:
                self.secrets.urlhaus_auth_key = str(ip_cfg["urlhaus_auth_key"]).strip()

        if "telegram" in payload:
            tg = payload["telegram"]
            if "enabled" in tg:
                self.telegram_enabled = bool(tg["enabled"])
            if "chat_id" in tg and tg["chat_id"] is not None:
                self.telegram_chat_id = str(tg["chat_id"]).strip()
            if "bot_token" in tg and tg["bot_token"]:
                self.secrets.telegram_bot_token = str(tg["bot_token"]).strip()
            if "min_severity" in tg:
                sev = str(tg["min_severity"]).lower()
                if sev not in {"critical", "high", "medium", "low", "informational"}:
                    raise ValidationError("Invalid Telegram min_severity.")
                self.telegram_min_severity = sev
            if "include_sensitive" in tg:
                self.telegram_include_sensitive = bool(tg["include_sensitive"])
            if "cooldown_seconds" in tg:
                self.telegram_cooldown_seconds = max(10, int(tg["cooldown_seconds"]))


def load_settings(config_path: Path | None = None) -> AppSettings:
    """Load settings from JSON config file and environment variables."""
    path = config_path or (PROJECT_ROOT / "config" / "default.json")
    raw: dict[str, Any] = {}
    if path.exists():
        raw = json.loads(path.read_text(encoding="utf-8"))

    mon = raw.get("monitoring", {})
    disc = raw.get("discovery", {})
    sec = raw.get("security", {})
    ai = raw.get("ai", {})
    tg = raw.get("telegram", {})

    targets = [
        HealthTarget(
            name=t.get("name", t["host"]),
            host=t["host"],
            port=int(t.get("port", 53)),
            kind=t.get("kind", "tcp"),
        )
        for t in mon.get("health_targets", [])
    ]

    allowed_origins_env = os.getenv("NETSENTRY_ALLOWED_ORIGINS")
    allowed_origins = (
        [o.strip() for o in allowed_origins_env.split(",") if o.strip()]
        if allowed_origins_env
        else sec.get(
            "allowed_origins",
            [
                "http://127.0.0.1:5173",
                "http://localhost:5173",
                "http://127.0.0.1:8765",
                "http://localhost:8765",
            ],
        )
    )

    secrets = RuntimeSecrets(
        api_token=os.getenv("NETSENTRY_API_TOKEN", ""),
        ai_api_key=os.getenv("NETSENTRY_AI_API_KEY", ""),
        abuseipdb_api_key=os.getenv("NETSENTRY_ABUSEIPDB_API_KEY", ""),
        virustotal_api_key=os.getenv("NETSENTRY_VIRUSTOTAL_API_KEY", ""),
        otx_api_key=os.getenv("NETSENTRY_OTX_API_KEY", ""),
        urlhaus_auth_key=os.getenv("NETSENTRY_URLHAUS_AUTH_KEY", ""),
        telegram_bot_token=os.getenv("NETSENTRY_TELEGRAM_BOT_TOKEN", ""),
    )

    settings = AppSettings(
        app_name=raw.get("app_name", "NetSentry"),
        organization=raw.get("organization", "911's LAB"),
        version=raw.get("version", "1.0.0"),
        host=os.getenv("NETSENTRY_HOST", "127.0.0.1"),
        port=int(os.getenv("NETSENTRY_PORT", "8765")),
        remote_access=_parse_bool(os.getenv("NETSENTRY_REMOTE_ACCESS"), sec.get("remote_access", False)),
        allowed_origins=allowed_origins,
        data_dir=Path(os.getenv("NETSENTRY_DATA_DIR", str(PROJECT_ROOT / "data"))),
        log_dir=Path(os.getenv("NETSENTRY_LOG_DIR", str(PROJECT_ROOT / "logs"))),
        reports_dir=Path(os.getenv("NETSENTRY_REPORTS_DIR", str(PROJECT_ROOT / "reports"))),
        db_url=os.getenv("NETSENTRY_DB_URL", ""),
        monitor_interval_seconds=int(
            os.getenv("NETSENTRY_MONITOR_INTERVAL_SEC", mon.get("interval_seconds", 5))
        ),
        history_limit=int(mon.get("history_limit", 500)),
        retention_days=int(os.getenv("NETSENTRY_RETENTION_DAYS", mon.get("retention_days", 30))),
        dns_test_domain=mon.get("dns_test_domain", "example.com"),
        health_targets=targets or AppSettings().health_targets,
        discovery_rate_limit_ms=int(
            os.getenv("NETSENTRY_DISCOVERY_RATE_LIMIT_MS", disc.get("rate_limit_ms", 40))
        ),
        discovery_connect_timeout_sec=float(disc.get("connect_timeout_sec", 0.6)),
        discovery_max_hosts=int(disc.get("max_hosts", 256)),
        discovery_probe_ports=[int(p) for p in disc.get("probe_ports", [22, 53, 80, 443, 8080])],
        local_only_mode=_parse_bool(
            os.getenv("NETSENTRY_LOCAL_ONLY_MODE"), sec.get("local_only_mode", True)
        ),
        ai_enabled=_parse_bool(os.getenv("NETSENTRY_AI_ENABLED"), ai.get("enabled", False)),
        ai_endpoint=os.getenv(
            "NETSENTRY_AI_ENDPOINT", ai.get("endpoint", "https://openrouter.ai/api/v1/chat/completions")
        ),
        ai_model=os.getenv("NETSENTRY_AI_MODEL", ai.get("model", "openai/gpt-4o-mini")),
        ai_temperature=float(os.getenv("NETSENTRY_AI_TEMPERATURE", ai.get("temperature", 0.2))),
        ai_max_tokens=int(os.getenv("NETSENTRY_AI_MAX_TOKENS", ai.get("max_tokens", 700))),
        ai_timeout_sec=int(os.getenv("NETSENTRY_AI_TIMEOUT_SEC", ai.get("timeout_sec", 25))),
        ai_sanitize_ips=_parse_bool(
            os.getenv("NETSENTRY_AI_SANITIZE_IPS"), ai.get("sanitize_ips", True)
        ),
        telegram_enabled=_parse_bool(
            os.getenv("NETSENTRY_TELEGRAM_ENABLED"), tg.get("enabled", False)
        ),
        telegram_chat_id=os.getenv("NETSENTRY_TELEGRAM_CHAT_ID", ""),
        telegram_min_severity=os.getenv(
            "NETSENTRY_TELEGRAM_MIN_SEVERITY", tg.get("min_severity", "high")
        ),
        telegram_include_sensitive=_parse_bool(
            os.getenv("NETSENTRY_TELEGRAM_INCLUDE_SENSITIVE"), tg.get("include_sensitive", False)
        ),
        telegram_cooldown_seconds=int(tg.get("cooldown_seconds", 120)),
        secrets=secrets,
    )
    return settings
