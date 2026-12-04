"""Threat intelligence provider base, caching, rate limiting, and private-IP guard."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import desc, select

from backend.app.config.settings import AppSettings
from backend.app.core.security import (
    SlidingWindowRateLimiter,
    is_private_or_local_ip,
    validate_domain,
    validate_ip,
)
from backend.app.database.engine import DatabaseManager
from backend.app.database.models import ThreatIntelResult


@dataclass
class IntelLookupResult:
    indicator: str
    indicator_type: str
    provider: str
    status: str  # ok, unavailable, local_only, skipped_private, error
    reputation_label: str  # clean, suspicious, malicious, unknown
    risk_score: int | None
    summary: str
    queried_at: str
    cached: bool = False
    raw_metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ThreatIntelProvider(ABC):
    name: str = "base"
    supports_ip: bool = False
    supports_domain: bool = False
    is_external: bool = True

    @abstractmethod
    def is_configured(self, settings: AppSettings) -> bool:
        raise NotImplementedError

    @abstractmethod
    async def lookup_ip(self, ip: str, settings: AppSettings) -> IntelLookupResult:
        raise NotImplementedError

    @abstractmethod
    async def lookup_domain(self, domain: str, settings: AppSettings) -> IntelLookupResult:
        raise NotImplementedError


class ThreatIntelManager:
    """Coordinates provider lookups with privacy guards, caching, and rate limits."""

    def __init__(
        self,
        settings: AppSettings,
        db: DatabaseManager,
        providers: list[ThreatIntelProvider],
    ) -> None:
        self.settings = settings
        self.db = db
        self.providers = providers
        self.rate_limiter = SlidingWindowRateLimiter(max_calls=20, window_seconds=60.0)

    async def lookup_ip(
        self, ip: str, *, allow_external: bool = False
    ) -> dict[str, Any]:
        addr = validate_ip(ip)
        ip_str = str(addr)
        is_private = is_private_or_local_ip(ip_str)
        results: list[dict[str, Any]] = []
        now = datetime.now(timezone.utc)

        for provider in self.providers:
            if not provider.supports_ip:
                continue

            if provider.is_external and is_private:
                results.append(
                    IntelLookupResult(
                        indicator=ip_str,
                        indicator_type="ip",
                        provider=provider.name,
                        status="skipped_private",
                        reputation_label="unknown",
                        risk_score=None,
                        summary="Private/local IP addresses are never sent to external threat-intelligence services.",
                        queried_at=now.isoformat(),
                    ).to_dict()
                )
                continue

            if provider.is_external and self.settings.local_only_mode and not allow_external:
                results.append(
                    IntelLookupResult(
                        indicator=ip_str,
                        indicator_type="ip",
                        provider=provider.name,
                        status="local_only",
                        reputation_label="unknown",
                        risk_score=None,
                        summary="Local-only mode is active; external lookup skipped.",
                        queried_at=now.isoformat(),
                    ).to_dict()
                )
                continue

            cached = await self._get_cached(ip_str, provider.name)
            if cached:
                results.append(cached)
                continue

            if not provider.is_configured(self.settings):
                results.append(
                    IntelLookupResult(
                        indicator=ip_str,
                        indicator_type="ip",
                        provider=provider.name,
                        status="unavailable",
                        reputation_label="unknown",
                        risk_score=None,
                        summary=f"Provider {provider.name} API key is not configured (unavailable != clean).",
                        queried_at=now.isoformat(),
                    ).to_dict()
                )
                continue

            self.rate_limiter.check(f"intel:{provider.name}")
            res = await provider.lookup_ip(ip_str, self.settings)
            await self._save_cache(res)
            results.append(res.to_dict())

        return {
            "indicator": ip_str,
            "indicator_type": "ip",
            "is_private": is_private,
            "local_only_mode": self.settings.local_only_mode,
            "results": results,
            "privacy_notice": (
                "Private IP: never transmitted externally."
                if is_private
                else "Public IP: external providers require explicit consent or local_only_mode=false."
            ),
        }

    async def lookup_domain(
        self, domain: str, *, allow_external: bool = False
    ) -> dict[str, Any]:
        clean_domain = validate_domain(domain)
        is_internal = clean_domain.endswith((".local", ".lan", ".internal", ".home", ".arpa"))
        results: list[dict[str, Any]] = []
        now = datetime.now(timezone.utc)

        for provider in self.providers:
            if not provider.supports_domain:
                continue

            if provider.is_external and is_internal:
                results.append(
                    IntelLookupResult(
                        indicator=clean_domain,
                        indicator_type="domain",
                        provider=provider.name,
                        status="skipped_private",
                        reputation_label="unknown",
                        risk_score=None,
                        summary="Internal/local domain names are never sent to external providers.",
                        queried_at=now.isoformat(),
                    ).to_dict()
                )
                continue

            if provider.is_external and self.settings.local_only_mode and not allow_external:
                results.append(
                    IntelLookupResult(
                        indicator=clean_domain,
                        indicator_type="domain",
                        provider=provider.name,
                        status="local_only",
                        reputation_label="unknown",
                        risk_score=None,
                        summary="Local-only mode is active; external lookup skipped.",
                        queried_at=now.isoformat(),
                    ).to_dict()
                )
                continue

            cached = await self._get_cached(clean_domain, provider.name)
            if cached:
                results.append(cached)
                continue

            if not provider.is_configured(self.settings):
                results.append(
                    IntelLookupResult(
                        indicator=clean_domain,
                        indicator_type="domain",
                        provider=provider.name,
                        status="unavailable",
                        reputation_label="unknown",
                        risk_score=None,
                        summary=f"Provider {provider.name} API key is not configured (unavailable != clean).",
                        queried_at=now.isoformat(),
                    ).to_dict()
                )
                continue

            self.rate_limiter.check(f"intel:{provider.name}")
            res = await provider.lookup_domain(clean_domain, self.settings)
            await self._save_cache(res)
            results.append(res.to_dict())

        return {
            "indicator": clean_domain,
            "indicator_type": "domain",
            "is_internal": is_internal,
            "local_only_mode": self.settings.local_only_mode,
            "results": results,
        }

    async def _get_cached(self, indicator: str, provider: str) -> dict[str, Any] | None:
        now = datetime.now(timezone.utc)
        async with self.db.session() as db:
            row = await db.scalar(
                select(ThreatIntelResult)
                .where(
                    ThreatIntelResult.indicator == indicator,
                    ThreatIntelResult.provider == provider,
                    ThreatIntelResult.expires_at > now,
                )
                .order_by(desc(ThreatIntelResult.queried_at))
            )
            if not row:
                return None
            return IntelLookupResult(
                indicator=row.indicator,
                indicator_type=row.indicator_type,
                provider=row.provider,
                status=row.status,
                reputation_label=row.reputation_label,
                risk_score=row.risk_score,
                summary=row.summary,
                queried_at=row.queried_at.isoformat(),
                cached=True,
                raw_metadata=row.raw_metadata,
            ).to_dict()

    async def _save_cache(self, res: IntelLookupResult) -> None:
        if res.status != "ok":
            return
        now = datetime.now(timezone.utc)
        expires = now + timedelta(hours=6)
        async with self.db.session() as db:
            db.add(
                ThreatIntelResult(
                    indicator=res.indicator,
                    indicator_type=res.indicator_type,
                    provider=res.provider,
                    status=res.status,
                    reputation_label=res.reputation_label,
                    risk_score=res.risk_score,
                    summary=res.summary,
                    raw_metadata=res.raw_metadata,
                    queried_at=now,
                    expires_at=expires,
                )
            )
            await db.commit()
