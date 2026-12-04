"""Provider adapters: AbuseIPDB, VirusTotal, AlienVault OTX, URLhaus, and local DNS intel."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import socket

import httpx

from backend.app.config.settings import AppSettings
from backend.app.core.security import is_private_or_local_ip
from backend.app.detection.engine import shannon_entropy
from backend.app.intelligence.base import IntelLookupResult, ThreatIntelProvider


class DNSIntelligenceProvider(ThreatIntelProvider):
    """Local DNS-based intelligence & structural indicator analysis (no API key needed)."""

    name = "dns_local"
    supports_ip = True
    supports_domain = True
    is_external = False

    def is_configured(self, settings: AppSettings) -> bool:
        return True

    async def lookup_ip(self, ip: str, settings: AppSettings) -> IntelLookupResult:
        now = datetime.now(timezone.utc).isoformat()
        is_priv = is_private_or_local_ip(ip)
        loop = asyncio.get_running_loop()

        def _ptr() -> str | None:
            try:
                host, _, _ = socket.gethostbyaddr(ip)
                return host
            except OSError:
                return None

        ptr = await loop.run_in_executor(None, _ptr)
        return IntelLookupResult(
            indicator=ip,
            indicator_type="ip",
            provider=self.name,
            status="ok",
            reputation_label="unknown",
            risk_score=None,
            summary=(
                f"Private/local IP ({ptr or 'no PTR record'})."
                if is_priv
                else f"Public IP; reverse DNS PTR: {ptr or 'none'}. Reputation requires an external provider."
            ),
            queried_at=now,
            raw_metadata={"ptr": ptr, "is_private": is_priv},
        )

    async def lookup_domain(self, domain: str, settings: AppSettings) -> IntelLookupResult:
        now = datetime.now(timezone.utc).isoformat()
        loop = asyncio.get_running_loop()

        def _resolve() -> list[str]:
            try:
                infos = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
                return sorted({info[4][0] for info in infos})
            except OSError:
                return []

        ips = await loop.run_in_executor(None, _resolve)
        label = domain.split(".")[0]
        entropy = round(shannon_entropy(label), 2)
        suspicious = entropy >= 3.7 and len(label) >= 14
        return IntelLookupResult(
            indicator=domain,
            indicator_type="domain",
            provider=self.name,
            status="ok",
            reputation_label="suspicious" if suspicious else "unknown",
            risk_score=55 if suspicious else None,
            summary=(
                f"Resolved to {', '.join(ips) if ips else 'no A/AAAA records'}; "
                f"primary label entropy={entropy}."
            ),
            queried_at=now,
            raw_metadata={"resolved_ips": ips, "label_entropy": entropy},
        )


class AbuseIPDBProvider(ThreatIntelProvider):
    name = "abuseipdb"
    supports_ip = True
    supports_domain = False
    is_external = True

    def is_configured(self, settings: AppSettings) -> bool:
        return bool(settings.secrets.abuseipdb_api_key)

    async def lookup_ip(self, ip: str, settings: AppSettings) -> IntelLookupResult:
        now = datetime.now(timezone.utc).isoformat()
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    params={"ipAddress": ip, "maxAgeInDays": "90"},
                    headers={"Key": settings.secrets.abuseipdb_api_key, "Accept": "application/json"},
                )
                resp.raise_for_status()
                data = resp.json().get("data", {})
            score = int(data.get("abuseConfidenceScore", 0))
            label = "malicious" if score >= 75 else ("suspicious" if score >= 25 else "clean")
            return IntelLookupResult(
                indicator=ip,
                indicator_type="ip",
                provider=self.name,
                status="ok",
                reputation_label=label,
                risk_score=score,
                summary=f"Abuse confidence {score}% ({data.get('totalReports', 0)} reports, ISP: {data.get('isp', 'unknown')}).",
                queried_at=now,
                raw_metadata={
                    "country_code": data.get("countryCode"),
                    "isp": data.get("isp"),
                    "usage_type": data.get("usageType"),
                    "total_reports": data.get("totalReports"),
                },
            )
        except Exception as exc:
            return IntelLookupResult(
                indicator=ip,
                indicator_type="ip",
                provider=self.name,
                status="error",
                reputation_label="unknown",
                risk_score=None,
                summary=f"AbuseIPDB lookup unavailable: {type(exc).__name__}",
                queried_at=now,
            )

    async def lookup_domain(self, domain: str, settings: AppSettings) -> IntelLookupResult:
        raise NotImplementedError


class VirusTotalProvider(ThreatIntelProvider):
    name = "virustotal"
    supports_ip = True
    supports_domain = True
    is_external = True

    def is_configured(self, settings: AppSettings) -> bool:
        return bool(settings.secrets.virustotal_api_key)

    async def _query(self, path: str, indicator: str, kind: str, settings: AppSettings) -> IntelLookupResult:
        now = datetime.now(timezone.utc).isoformat()
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.get(
                    f"https://www.virustotal.com/api/v3/{path}",
                    headers={"x-apikey": settings.secrets.virustotal_api_key},
                )
                resp.raise_for_status()
                attrs = resp.json().get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            malicious = int(stats.get("malicious", 0))
            suspicious = int(stats.get("suspicious", 0))
            total = max(1, sum(int(v) for v in stats.values()))
            score = min(100, int(((malicious * 2 + suspicious) / total) * 100))
            label = "malicious" if malicious >= 3 else ("suspicious" if malicious + suspicious > 0 else "clean")
            return IntelLookupResult(
                indicator=indicator,
                indicator_type=kind,
                provider=self.name,
                status="ok",
                reputation_label=label,
                risk_score=score,
                summary=f"VirusTotal detections: {malicious} malicious, {suspicious} suspicious across {total} engines.",
                queried_at=now,
                raw_metadata={"stats": stats, "country": attrs.get("country"), "as_owner": attrs.get("as_owner")},
            )
        except Exception as exc:
            return IntelLookupResult(
                indicator=indicator,
                indicator_type=kind,
                provider=self.name,
                status="error",
                reputation_label="unknown",
                risk_score=None,
                summary=f"VirusTotal lookup unavailable: {type(exc).__name__}",
                queried_at=now,
            )

    async def lookup_ip(self, ip: str, settings: AppSettings) -> IntelLookupResult:
        return await self._query(f"ip_addresses/{ip}", ip, "ip", settings)

    async def lookup_domain(self, domain: str, settings: AppSettings) -> IntelLookupResult:
        return await self._query(f"domains/{domain}", domain, "domain", settings)


class AlienVaultOTXProvider(ThreatIntelProvider):
    name = "otx"
    supports_ip = True
    supports_domain = True
    is_external = True

    def is_configured(self, settings: AppSettings) -> bool:
        return bool(settings.secrets.otx_api_key)

    async def _query(self, section: str, indicator: str, kind: str, settings: AppSettings) -> IntelLookupResult:
        now = datetime.now(timezone.utc).isoformat()
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.get(
                    f"https://otx.alienvault.com/api/v1/indicators/{section}/{indicator}/general",
                    headers={"X-OTX-API-KEY": settings.secrets.otx_api_key},
                )
                resp.raise_for_status()
                data = resp.json()
            pulses = int(data.get("pulse_info", {}).get("count", 0))
            label = "malicious" if pulses >= 5 else ("suspicious" if pulses > 0 else "clean")
            return IntelLookupResult(
                indicator=indicator,
                indicator_type=kind,
                provider=self.name,
                status="ok",
                reputation_label=label,
                risk_score=min(100, pulses * 15),
                summary=f"AlienVault OTX referenced in {pulses} threat pulse(s).",
                queried_at=now,
                raw_metadata={"pulse_count": pulses, "country_name": data.get("country_name")},
            )
        except Exception as exc:
            return IntelLookupResult(
                indicator=indicator,
                indicator_type=kind,
                provider=self.name,
                status="error",
                reputation_label="unknown",
                risk_score=None,
                summary=f"OTX lookup unavailable: {type(exc).__name__}",
                queried_at=now,
            )

    async def lookup_ip(self, ip: str, settings: AppSettings) -> IntelLookupResult:
        return await self._query("IPv4" if ":" not in ip else "IPv6", ip, "ip", settings)

    async def lookup_domain(self, domain: str, settings: AppSettings) -> IntelLookupResult:
        return await self._query("domain", domain, "domain", settings)


class URLhausProvider(ThreatIntelProvider):
    name = "urlhaus"
    supports_ip = False
    supports_domain = True
    is_external = True

    def is_configured(self, settings: AppSettings) -> bool:
        return bool(settings.secrets.urlhaus_auth_key)

    async def lookup_ip(self, ip: str, settings: AppSettings) -> IntelLookupResult:
        raise NotImplementedError

    async def lookup_domain(self, domain: str, settings: AppSettings) -> IntelLookupResult:
        now = datetime.now(timezone.utc).isoformat()
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(
                    "https://urlhaus-api.abuse.ch/v1/host/",
                    data={"host": domain},
                    headers={"Auth-Key": settings.secrets.urlhaus_auth_key},
                )
                resp.raise_for_status()
                data = resp.json()
            status_val = data.get("query_status", "")
            urls_count = int(data.get("url_count", 0) or 0)
            label = "malicious" if status_val == "ok" and urls_count > 0 else "clean"
            return IntelLookupResult(
                indicator=domain,
                indicator_type="domain",
                provider=self.name,
                status="ok",
                reputation_label=label,
                risk_score=85 if label == "malicious" else 0,
                summary=f"URLhaus host status: {status_val} ({urls_count} associated URLs).",
                queried_at=now,
                raw_metadata={"query_status": status_val, "url_count": urls_count},
            )
        except Exception as exc:
            return IntelLookupResult(
                indicator=domain,
                indicator_type="domain",
                provider=self.name,
                status="error",
                reputation_label="unknown",
                risk_score=None,
                summary=f"URLhaus lookup unavailable: {type(exc).__name__}",
                queried_at=now,
            )
