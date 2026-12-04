"""Lightweight async monitoring worker with bounded buffers and honest platform telemetry."""

from __future__ import annotations

import asyncio
from collections import deque
from datetime import datetime, timezone
import logging
import time
from typing import Any, Callable, Coroutine
import uuid

from sqlalchemy import select

from backend.app.config.settings import AppSettings
from backend.app.database.engine import DatabaseManager
from backend.app.database.models import MonitoringSession, NetworkEvent, TrafficMeasurement
from backend.app.network.probes import dns_lookup_probe, icmp_ping_probe, tcp_connect_probe
from backend.app.platform.base import PlatformAdapter

logger = logging.getLogger("netsentry.monitoring")


class MonitoringEngine:
    """Collects real network telemetry on a configurable interval."""

    def __init__(
        self,
        settings: AppSettings,
        db: DatabaseManager,
        adapter: PlatformAdapter,
        on_sample_callback: Callable[[dict[str, Any]], Coroutine[Any, Any, None]] | None = None,
    ) -> None:
        self.settings = settings
        self.db = db
        self.adapter = adapter
        self.on_sample_callback = on_sample_callback

        self._task: asyncio.Task[None] | None = None
        self._pause_event = asyncio.Event()
        self._pause_event.set()
        self._stop_requested = False

        self.buffer: deque[dict[str, Any]] = deque(maxlen=settings.history_limit)
        self._prev_counters: tuple[float, int, int] | None = None
        self._baseline_gateway: str | None = None
        self._baseline_dns: list[str] | None = None

        self.status: dict[str, Any] = {
            "state": "stopped",  # stopped, running, paused
            "session_id": None,
            "interface_name": None,
            "interval_seconds": settings.monitor_interval_seconds,
            "started_at": None,
            "samples_collected": 0,
            "last_sample_at": None,
            "measurement_mode": "probe_only",
            "limitations": [],
            "last_error": None,
        }

    def get_status(self) -> dict[str, Any]:
        return dict(self.status)

    def get_recent_samples(self, limit: int = 120) -> list[dict[str, Any]]:
        items = list(self.buffer)
        return items[-max(1, min(limit, len(items) or 1)) :] if items else []

    async def start(
        self,
        *,
        interface_name: str | None = None,
        interval_seconds: int | None = None,
    ) -> dict[str, Any]:
        if self._task and not self._task.done():
            if self.status["state"] == "paused":
                return await self.resume()
            return self.get_status()

        if interval_seconds is not None:
            self.settings.monitor_interval_seconds = max(1, min(3600, int(interval_seconds)))

        session_id = str(uuid.uuid4())[:12]
        now = datetime.now(timezone.utc)
        self._stop_requested = False
        self._pause_event.set()
        self._prev_counters = None

        counters = self.adapter.get_traffic_counters(interface_name)
        limitations = [counters.limitation] if counters.limitation else []
        mode = "full_counters+probes" if counters.available else "probe_only"

        async with self.db.session() as db:
            db.add(
                MonitoringSession(
                    id=session_id,
                    interface_name=interface_name or "all",
                    interval_seconds=self.settings.monitor_interval_seconds,
                    status="running",
                    started_at=now,
                    measurement_source=counters.source if counters.available else "application_probes",
                )
            )
            await db.commit()

        self.status = {
            "state": "running",
            "session_id": session_id,
            "interface_name": interface_name or "all",
            "interval_seconds": self.settings.monitor_interval_seconds,
            "started_at": now.isoformat(),
            "samples_collected": 0,
            "last_sample_at": None,
            "measurement_mode": mode,
            "limitations": limitations,
            "last_error": None,
        }
        self._task = asyncio.create_task(self._loop(session_id, interface_name))
        return self.get_status()

    async def pause(self) -> dict[str, Any]:
        if self.status["state"] == "running":
            self._pause_event.clear()
            self.status["state"] = "paused"
            if self.status["session_id"]:
                async with self.db.session() as db:
                    sess = await db.scalar(
                        select(MonitoringSession).where(MonitoringSession.id == self.status["session_id"])
                    )
                    if sess:
                        sess.status = "paused"
                        await db.commit()
        return self.get_status()

    async def resume(self) -> dict[str, Any]:
        if self.status["state"] == "paused":
            self._pause_event.set()
            self.status["state"] = "running"
            if self.status["session_id"]:
                async with self.db.session() as db:
                    sess = await db.scalar(
                        select(MonitoringSession).where(MonitoringSession.id == self.status["session_id"])
                    )
                    if sess:
                        sess.status = "running"
                        await db.commit()
        return self.get_status()

    async def stop(self) -> dict[str, Any]:
        self._stop_requested = True
        self._pause_event.set()
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        session_id = self.status.get("session_id")
        if session_id:
            async with self.db.session() as db:
                sess = await db.scalar(
                    select(MonitoringSession).where(MonitoringSession.id == session_id)
                )
                if sess:
                    sess.status = "stopped"
                    sess.ended_at = datetime.now(timezone.utc)
                    sess.samples_collected = self.status.get("samples_collected", 0)
                    await db.commit()
        self.status["state"] = "stopped"
        return self.get_status()

    async def collect_single_sample(
        self, session_id: str, interface_name: str | None = None
    ) -> dict[str, Any]:
        """Collect one real telemetry sample and persist it."""
        now = datetime.now(timezone.utc)
        mono = time.monotonic()

        counters = self.adapter.get_traffic_counters(interface_name)
        upload_bps: float | None = None
        download_bps: float | None = None
        limitations: list[str] = []
        if counters.limitation:
            limitations.append(counters.limitation)

        if counters.available and counters.bytes_sent is not None and counters.bytes_recv is not None:
            if self._prev_counters is not None:
                prev_t, prev_tx, prev_rx = self._prev_counters
                dt = max(0.2, mono - prev_t)
                upload_bps = round(max(0, counters.bytes_sent - prev_tx) * 8.0 / dt, 2)
                download_bps = round(max(0, counters.bytes_recv - prev_rx) * 8.0 / dt, 2)
            else:
                upload_bps = 0.0
                download_bps = 0.0
            self._prev_counters = (mono, counters.bytes_sent, counters.bytes_recv)

        active_conns, _conn_src, conn_lim = self.adapter.get_active_connection_count()
        if conn_lim:
            limitations.append(conn_lim)

        gateway = self.adapter.get_gateway()
        dns_servers, _dns_src = self.adapter.get_dns_servers()

        # Check gateway & DNS baseline change events
        config_events: list[NetworkEvent] = []
        if gateway.ip_address:
            if self._baseline_gateway is None:
                self._baseline_gateway = gateway.ip_address
            elif self._baseline_gateway != gateway.ip_address:
                config_events.append(
                    NetworkEvent(
                        event_type="gateway_change",
                        severity="medium",
                        source="monitoring_engine",
                        target=gateway.ip_address,
                        success=True,
                        metadata_json={
                            "previous_gateway": self._baseline_gateway,
                            "new_gateway": gateway.ip_address,
                        },
                        message=f"Default gateway changed from {self._baseline_gateway} to {gateway.ip_address}.",
                        timestamp=now,
                    )
                )
                self._baseline_gateway = gateway.ip_address

        if dns_servers:
            if self._baseline_dns is None:
                self._baseline_dns = list(dns_servers)
            elif self._baseline_dns != dns_servers:
                config_events.append(
                    NetworkEvent(
                        event_type="dns_config_change",
                        severity="medium",
                        source="monitoring_engine",
                        target=",".join(dns_servers),
                        success=True,
                        metadata_json={
                            "previous_dns": self._baseline_dns,
                            "new_dns": dns_servers,
                        },
                        message=f"Configured DNS resolvers changed from {self._baseline_dns} to {dns_servers}.",
                        timestamp=now,
                    )
                )
                self._baseline_dns = list(dns_servers)

        # Run gateway, DNS, and trusted health target probes concurrently for speed
        async def _probe_gateway():
            if not gateway.ip_address:
                return None, None, None
            gw_ping = await icmp_ping_probe(gateway.ip_address, count=1, timeout=1.0)
            if gw_ping.success:
                return True, gw_ping.latency_ms, gw_ping.packet_loss_pct
            tcp_gw = await tcp_connect_probe(gateway.ip_address, 80, timeout=0.8)
            if tcp_gw.success:
                return True, tcp_gw.latency_ms, 0.0
            return False, gw_ping.latency_ms, gw_ping.packet_loss_pct

        resolver_ip = dns_servers[0] if dns_servers else None
        dns_coro = dns_lookup_probe(
            self.settings.dns_test_domain, resolver_ip=resolver_ip, timeout=1.5
        )
        targets_coro = asyncio.gather(
            *[
                tcp_connect_probe(t.host, t.port, timeout=1.5)
                for t in self.settings.health_targets[:4]
            ]
        )
        ping_coro = (
            icmp_ping_probe(self.settings.health_targets[0].host, count=1, timeout=1.2)
            if self.settings.health_targets
            else asyncio.sleep(0, result=None)
        )

        (gw_reachable, gw_latency, gw_loss), dns_res, target_results, ping_res = await asyncio.gather(
            _probe_gateway(), dns_coro, targets_coro, ping_coro
        )

        ok_targets = [r for r in target_results if r.success]
        internet_reachable = len(ok_targets) > 0 if target_results else dns_res.success
        latencies = [r.latency_ms for r in ok_targets if r.latency_ms is not None]
        avg_latency = round(sum(latencies) / len(latencies), 2) if latencies else gw_latency

        packet_loss_pct = gw_loss
        if ping_res is not None:
            if ping_res.packet_loss_pct is not None:
                packet_loss_pct = ping_res.packet_loss_pct
            if avg_latency is None and ping_res.latency_ms is not None:
                avg_latency = ping_res.latency_ms

        # Calculate honest Network Health Score (0..100)
        health = 100.0
        if gw_reachable is False:
            health -= 35.0
        if not internet_reachable:
            health -= 35.0
        if not dns_res.success:
            health -= 20.0
        if packet_loss_pct is not None and packet_loss_pct > 0:
            health -= min(30.0, packet_loss_pct * 0.4)
        if avg_latency is not None and avg_latency > 120:
            health -= min(20.0, (avg_latency - 120) / 20.0)
        health = round(max(0.0, min(100.0, health)), 1)

        limitation_text = " | ".join(dict.fromkeys(limitations)) if limitations else None
        measurement_mode = "full_counters+probes" if counters.available else "probe_only"

        sample = {
            "session_id": session_id,
            "interface_name": interface_name or "all",
            "timestamp": now.isoformat(),
            "upload_bps": upload_bps,
            "download_bps": download_bps,
            "total_bytes_sent": counters.bytes_sent,
            "total_bytes_recv": counters.bytes_recv,
            "active_connections": active_conns,
            "latency_ms": avg_latency,
            "packet_loss_pct": packet_loss_pct,
            "dns_resolution_ms": dns_res.latency_ms,
            "dns_ok": dns_res.success,
            "gateway_ip": gateway.ip_address,
            "gateway_reachable": gw_reachable,
            "internet_reachable": internet_reachable,
            "health_score": health,
            "measurement_mode": measurement_mode,
            "limitations": limitation_text,
        }

        async with self.db.session() as db:
            db.add(
                TrafficMeasurement(
                    session_id=session_id,
                    interface_name=interface_name or "all",
                    timestamp=now,
                    upload_bps=upload_bps,
                    download_bps=download_bps,
                    total_bytes_sent=counters.bytes_sent,
                    total_bytes_recv=counters.bytes_recv,
                    active_connections=active_conns,
                    latency_ms=avg_latency,
                    packet_loss_pct=packet_loss_pct,
                    dns_resolution_ms=dns_res.latency_ms,
                    gateway_reachable=gw_reachable,
                    internet_reachable=internet_reachable,
                    health_score=health,
                    measurement_mode=measurement_mode,
                    limitations=limitation_text,
                )
            )
            db.add(
                NetworkEvent(
                    event_type="dns_probe",
                    severity="informational" if dns_res.success else "medium",
                    source="monitoring_engine",
                    target=self.settings.dns_test_domain,
                    success=dns_res.success,
                    latency_ms=dns_res.latency_ms,
                    metadata_json={"resolved": dns_res.resolved_addresses, "error": dns_res.error},
                    message=f"DNS probe for {self.settings.dns_test_domain}: {'ok' if dns_res.success else dns_res.error}",
                    timestamp=now,
                )
            )
            for res in target_results:
                db.add(
                    NetworkEvent(
                        event_type="connectivity_probe",
                        severity="informational" if res.success else "low",
                        source="monitoring_engine",
                        target=res.target,
                        success=res.success,
                        latency_ms=res.latency_ms,
                        metadata_json=res.details,
                        message=f"TCP probe {res.target}: {'ok' if res.success else res.error}",
                        timestamp=now,
                    )
                )
            for evt in config_events:
                db.add(evt)

            sess = await db.scalar(
                select(MonitoringSession).where(MonitoringSession.id == session_id)
            )
            if sess:
                sess.samples_collected += 1
            await db.commit()

        self.buffer.append(sample)
        self.status["samples_collected"] += 1
        self.status["last_sample_at"] = now.isoformat()
        self.status["measurement_mode"] = measurement_mode
        self.status["limitations"] = list(dict.fromkeys(limitations))

        if self.on_sample_callback:
            await self.on_sample_callback(sample)

        return sample

    async def _loop(self, session_id: str, interface_name: str | None) -> None:
        try:
            while not self._stop_requested:
                await self._pause_event.wait()
                if self._stop_requested:
                    break
                try:
                    await self.collect_single_sample(session_id, interface_name)
                    self.status["last_error"] = None
                except Exception as exc:
                    logger.exception("Monitoring sample error")
                    self.status["last_error"] = str(exc)

                interval = max(1, self.settings.monitor_interval_seconds)
                for _ in range(interval * 2):
                    if self._stop_requested:
                        break
                    await asyncio.sleep(0.5)
        except asyncio.CancelledError:
            raise
