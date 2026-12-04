"""NetSentry ASGI application entry point and service container."""

from __future__ import annotations

from contextlib import asynccontextmanager
from dataclasses import dataclass
import logging
from pathlib import Path
from typing import Any

from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.routing import Mount
from starlette.staticfiles import StaticFiles

from backend.app.ai.assistant import AISecurityAssistant
from backend.app.alerts.manager import AlertManager
from backend.app.api.routes import build_routes
from backend.app.api.ws import LiveBroadcastManager
from backend.app.config.settings import AppSettings, PROJECT_ROOT, load_settings
from backend.app.core.exceptions import NetSentryError
from backend.app.core.logging import configure_logging
from backend.app.core.security import verify_api_token
from backend.app.database.engine import DatabaseManager
from backend.app.detection.engine import DetectionEngine
from backend.app.discovery.scanner import DiscoveryManager
from backend.app.integrations.telegram import TelegramNotifier
from backend.app.intelligence.base import ThreatIntelManager
from backend.app.intelligence.providers import (
    AbuseIPDBProvider,
    AlienVaultOTXProvider,
    DNSIntelligenceProvider,
    URLhausProvider,
    VirusTotalProvider,
)
from backend.app.monitoring.engine import MonitoringEngine
from backend.app.platform.base import PlatformAdapter
from backend.app.platform.detector import detect_platform_adapter
from backend.app.reports.generator import ReportGenerator

logger = logging.getLogger("netsentry.main")


@dataclass
class ServiceContainer:
    settings: AppSettings
    db: DatabaseManager
    adapter: PlatformAdapter
    broadcaster: LiveBroadcastManager
    detection: DetectionEngine
    alerts: AlertManager
    telegram: TelegramNotifier
    intel: ThreatIntelManager
    ai: AISecurityAssistant
    reports: ReportGenerator
    discovery: DiscoveryManager
    monitoring: MonitoringEngine


class RemoteAuthMiddleware(BaseHTTPMiddleware):
    """Enforce Bearer token auth on /api/* when remote access is enabled."""

    def __init__(self, app, settings: AppSettings) -> None:
        super().__init__(app)
        self.settings = settings

    async def dispatch(self, request: Request, call_next) -> Response:
        if (
            (self.settings.remote_access or not self.settings.is_local_binding)
            and request.url.path.startswith("/api/")
            and request.url.path != "/api/health"
        ):
            auth_header = request.headers.get("Authorization", "")
            token = auth_header[7:].strip() if auth_header.startswith("Bearer ") else ""
            if not verify_api_token(token, self.settings.secrets.api_token):
                return JSONResponse(
                    {
                        "error": "unauthorized",
                        "message": "Valid Bearer API token required for remote access.",
                    },
                    status_code=401,
                )
        return await call_next(request)


async def build_services(settings: AppSettings | None = None) -> ServiceContainer:
    cfg = settings or load_settings()
    cfg.validate_security_posture()
    configure_logging(cfg.log_dir)

    db = DatabaseManager(cfg.db_url, cfg.data_dir)
    await db.initialize()

    adapter = detect_platform_adapter()
    broadcaster = LiveBroadcastManager()
    detection = DetectionEngine(cfg, db)
    await detection.ensure_default_rules()
    alerts = AlertManager(db)
    telegram = TelegramNotifier(cfg)
    intel = ThreatIntelManager(
        cfg,
        db,
        providers=[
            DNSIntelligenceProvider(),
            AbuseIPDBProvider(),
            VirusTotalProvider(),
            AlienVaultOTXProvider(),
            URLhausProvider(),
        ],
    )
    ai = AISecurityAssistant(cfg, db)
    reports = ReportGenerator(cfg, db)

    async def _on_sample(sample: dict[str, Any]) -> None:
        await broadcaster.broadcast("sample", sample)
        findings = await detection.evaluate()
        if findings:
            ingested = await alerts.ingest_findings(findings)
            for item in ingested:
                if item.get("is_new"):
                    await broadcaster.broadcast("alert", item)
                    await telegram.notify_alert(item)

    async def _on_discovery_event(evt: dict[str, Any]) -> None:
        await broadcaster.broadcast("discovery", evt)
        findings = await detection.evaluate()
        if findings:
            ingested = await alerts.ingest_findings(findings)
            for item in ingested:
                if item.get("is_new"):
                    await broadcaster.broadcast("alert", item)
                    await telegram.notify_alert(item)

    discovery = DiscoveryManager(cfg, db, adapter, on_event_callback=_on_discovery_event)
    monitoring = MonitoringEngine(cfg, db, adapter, on_sample_callback=_on_sample)

    return ServiceContainer(
        settings=cfg,
        db=db,
        adapter=adapter,
        broadcaster=broadcaster,
        detection=detection,
        alerts=alerts,
        telegram=telegram,
        intel=intel,
        ai=ai,
        reports=reports,
        discovery=discovery,
        monitoring=monitoring,
    )


def create_app(settings: AppSettings | None = None) -> Starlette:
    cfg = settings or load_settings()
    cfg.validate_security_posture()

    @asynccontextmanager
    async def lifespan(app: Starlette):
        services = await build_services(cfg)
        app.state.services = services
        logger.info("NetSentry backend started on %s:%s", cfg.host, cfg.port)
        try:
            yield
        finally:
            await services.monitoring.stop()
            await services.discovery.stop()
            await services.db.close()
            logger.info("NetSentry backend shut down cleanly.")

    routes = build_routes()
    frontend_dist = PROJECT_ROOT / "frontend" / "dist"
    if frontend_dist.exists():
        assets_dir = frontend_dist / "assets"
        if assets_dir.exists():
            routes.append(Mount("/assets", app=StaticFiles(directory=str(assets_dir)), name="assets"))

        async def spa_fallback(request: Request) -> Response:
            if request.url.path.startswith("/api/") or request.url.path == "/api":
                return JSONResponse(
                    {"error": "not_found", "message": "API endpoint not found."},
                    status_code=404,
                )
            return FileResponse(frontend_dist / "index.html")

        from starlette.routing import Route

        routes.append(Route("/", spa_fallback, methods=["GET"]))
        routes.append(Route("/{path:path}", spa_fallback, methods=["GET"]))

    async def handle_netsentry_error(request: Request, exc: NetSentryError) -> JSONResponse:
        return JSONResponse(
            {"error": exc.error_code, "message": exc.message, "details": exc.details},
            status_code=exc.status_code,
        )

    async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled error on %s", request.url.path)
        return JSONResponse(
            {"error": "internal_error", "message": "An unexpected internal error occurred."},
            status_code=500,
        )

    app = Starlette(
        debug=False,
        routes=routes,
        lifespan=lifespan,
        exception_handlers={
            NetSentryError: handle_netsentry_error,
            Exception: handle_unexpected_error,
        },
    )
    app.add_middleware(RemoteAuthMiddleware, settings=cfg)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )
    return app


app = create_app()
