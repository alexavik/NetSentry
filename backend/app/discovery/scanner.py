"""Authorized local subnet discovery engine with conservative rate limiting."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import logging
import socket
from typing import Any, Callable, Coroutine
import uuid

from sqlalchemy import select

from backend.app.config.settings import AppSettings
from backend.app.core.security import validate_authorized_subnet
from backend.app.database.engine import DatabaseManager
from backend.app.database.models import DeviceHistory, DiscoveredDevice, NetworkEvent
from backend.app.network.probes import tcp_connect_probe
from backend.app.network.utils import lookup_mac_vendor
from backend.app.platform.base import PlatformAdapter

logger = logging.getLogger("netsentry.discovery")


class DiscoveryManager:
    """Performs bounded, authorized local subnet device discovery."""

    def __init__(
        self,
        settings: AppSettings,
        db: DatabaseManager,
        adapter: PlatformAdapter,
        on_event_callback: Callable[[dict[str, Any]], Coroutine[Any, Any, None]] | None = None,
    ) -> None:
        self.settings = settings
        self.db = db
        self.adapter = adapter
        self.on_event_callback = on_event_callback

        self._task: asyncio.Task[None] | None = None
        self._cancel_requested = False
        self.state: dict[str, Any] = {
            "running": False,
            "scan_id": None,
            "subnet_cidr": None,
            "interface_name": None,
            "scanned_hosts": 0,
            "total_hosts": 0,
            "devices_found": 0,
            "new_devices": 0,
            "started_at": None,
            "completed_at": None,
            "last_error": None,
            "limitations": [],
        }

    def get_status(self) -> dict[str, Any]:
        return dict(self.state)

    async def start(self, subnet_cidr: str | None = None, interface_name: str | None = None) -> dict[str, Any]:
        if self._task and not self._task.done():
            return self.get_status()

        chosen_subnet = subnet_cidr
        chosen_iface = interface_name
        if not chosen_subnet:
            for iface in self.adapter.get_interfaces():
                if not iface.is_loopback and iface.status == "up" and iface.subnet_cidr:
                    if not chosen_iface or iface.name == chosen_iface:
                        chosen_subnet = iface.subnet_cidr
                        chosen_iface = iface.name
                        break
        if not chosen_subnet:
            chosen_subnet = "127.0.0.0/30"
            chosen_iface = "lo"

        network = validate_authorized_subnet(
            chosen_subnet, max_hosts=self.settings.discovery_max_hosts
        )
        hosts = [str(ip) for ip in network.hosts()]
        if not hosts:
            hosts = [str(network.network_address)]

        self._cancel_requested = False
        self.state = {
            "running": True,
            "scan_id": str(uuid.uuid4())[:12],
            "subnet_cidr": str(network),
            "interface_name": chosen_iface,
            "scanned_hosts": 0,
            "total_hosts": len(hosts),
            "devices_found": 0,
            "new_devices": 0,
            "started_at": datetime.now(timezone.utc).isoformat(),
            "completed_at": None,
            "last_error": None,
            "limitations": [],
        }
        self._task = asyncio.create_task(self._run_scan(str(network), chosen_iface, hosts))
        return self.get_status()

    async def stop(self) -> dict[str, Any]:
        self._cancel_requested = True
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        self.state["running"] = False
        self.state["completed_at"] = datetime.now(timezone.utc).isoformat()
        return self.get_status()

    async def _probe_host(
        self,
        ip_str: str,
        arp_map: dict[str, dict[str, str]],
        sem: asyncio.Semaphore,
        local_ips: set[str],
    ) -> dict[str, Any] | None:
        if self._cancel_requested:
            return None

        async with sem:
            await asyncio.sleep(self.settings.discovery_rate_limit_ms / 1000.0)
            open_ports: list[int] = []
            reachable = ip_str in local_ips or ip_str in arp_map

            for port in self.settings.discovery_probe_ports:
                if self._cancel_requested:
                    break
                res = await tcp_connect_probe(
                    ip_str, port, timeout=self.settings.discovery_connect_timeout_sec
                )
                if res.success:
                    reachable = True
                    open_ports.append(port)
                elif res.error and "Connection refused" in res.error:
                    # RST received from live host stack
                    reachable = True

            if not reachable:
                return None

            hostname = await self._reverse_dns(ip_str)
            arp_entry = arp_map.get(ip_str, {})
            mac = arp_entry.get("mac_address")
            vendor = lookup_mac_vendor(mac)

            return {
                "ip_address": ip_str,
                "mac_address": mac,
                "hostname": hostname,
                "vendor": vendor,
                "open_ports": open_ports,
                "discovery_method": (
                    "local_interface"
                    if ip_str in local_ips
                    else ("arp+tcp_probe" if mac else "tcp_probe")
                ),
            }

    async def _reverse_dns(self, ip_str: str) -> str | None:
        loop = asyncio.get_running_loop()

        def _lookup() -> str | None:
            try:
                name, _, _ = socket.gethostbyaddr(ip_str)
                return name
            except OSError:
                return None

        try:
            return await asyncio.wait_for(loop.run_in_executor(None, _lookup), timeout=0.6)
        except Exception:
            return None

    async def _run_scan(self, subnet_cidr: str, interface_name: str | None, hosts: list[str]) -> None:
        try:
            arp_list, arp_note = self.adapter.get_arp_neighbors()
            if arp_note:
                self.state["limitations"].append(arp_note)
            arp_map = {item["ip_address"]: item for item in arp_list}

            local_ips: set[str] = set()
            for iface in self.adapter.get_interfaces():
                local_ips.update(iface.ipv4_addresses)

            gateway = self.adapter.get_gateway()
            gw_ip = gateway.ip_address

            sem = asyncio.Semaphore(12)
            discovered_records: list[dict[str, Any]] = []

            async def _scan_one(ip: str) -> None:
                found = await self._probe_host(ip, arp_map, sem, local_ips)
                self.state["scanned_hosts"] += 1
                if found:
                    discovered_records.append(found)
                    self.state["devices_found"] = len(discovered_records)

            await asyncio.gather(*[_scan_one(ip) for ip in hosts])

            now = datetime.now(timezone.utc)
            seen_ips = {d["ip_address"] for d in discovered_records}
            new_ips: list[str] = []
            disappeared_ips: list[str] = []

            async with self.db.session() as db:
                for rec in discovered_records:
                    ip = rec["ip_address"]
                    existing = await db.scalar(
                        select(DiscoveredDevice).where(DiscoveredDevice.ip_address == ip)
                    )
                    if existing is None:
                        dev = DiscoveredDevice(
                            ip_address=ip,
                            mac_address=rec["mac_address"],
                            hostname=rec["hostname"],
                            vendor=rec["vendor"],
                            interface_name=interface_name,
                            subnet_cidr=subnet_cidr,
                            status="online",
                            classification="gateway" if ip == gw_ip else ("self" if ip in local_ips else "unknown"),
                            is_gateway=(ip == gw_ip),
                            open_ports=rec["open_ports"],
                            discovery_method=rec["discovery_method"],
                            first_seen=now,
                            last_seen=now,
                        )
                        db.add(dev)
                        await db.flush()
                        db.add(
                            DeviceHistory(
                                device_id=dev.id,
                                ip_address=ip,
                                event_type="discovered",
                                details={"subnet": subnet_cidr, "ports": rec["open_ports"]},
                                timestamp=now,
                            )
                        )
                        new_ips.append(ip)
                    else:
                        was_offline = existing.status == "offline"
                        existing.status = "online"
                        existing.last_seen = now
                        existing.interface_name = interface_name or existing.interface_name
                        existing.subnet_cidr = subnet_cidr
                        if rec["mac_address"]:
                            existing.mac_address = rec["mac_address"]
                        if rec["hostname"]:
                            existing.hostname = rec["hostname"]
                        if rec["vendor"]:
                            existing.vendor = rec["vendor"]
                        if rec["open_ports"]:
                            existing.open_ports = rec["open_ports"]
                        if was_offline:
                            db.add(
                                DeviceHistory(
                                    device_id=existing.id,
                                    ip_address=ip,
                                    event_type="online",
                                    details={"subnet": subnet_cidr},
                                    timestamp=now,
                                )
                            )

                # Mark previously online devices in same subnet that disappeared
                prev_devices = (
                    await db.scalars(
                        select(DiscoveredDevice).where(
                            DiscoveredDevice.subnet_cidr == subnet_cidr,
                            DiscoveredDevice.status == "online",
                        )
                    )
                ).all()
                for prev in prev_devices:
                    if prev.ip_address not in seen_ips and prev.ip_address not in local_ips:
                        prev.status = "offline"
                        disappeared_ips.append(prev.ip_address)
                        db.add(
                            DeviceHistory(
                                device_id=prev.id,
                                ip_address=prev.ip_address,
                                event_type="offline",
                                details={"subnet": subnet_cidr},
                                timestamp=now,
                            )
                        )

                if new_ips or disappeared_ips:
                    db.add(
                        NetworkEvent(
                            event_type="inventory_change",
                            severity="low" if new_ips else "informational",
                            source="discovery_scanner",
                            target=subnet_cidr,
                            success=True,
                            metadata_json={
                                "new_devices": new_ips,
                                "disappeared_devices": disappeared_ips,
                            },
                            message=f"Discovery on {subnet_cidr}: {len(new_ips)} new, {len(disappeared_ips)} offline.",
                            timestamp=now,
                        )
                    )

                await db.commit()

            self.state["new_devices"] = len(new_ips)
            if self.on_event_callback and (new_ips or disappeared_ips):
                await self.on_event_callback(
                    {
                        "type": "discovery_completed",
                        "subnet_cidr": subnet_cidr,
                        "new_devices": new_ips,
                        "disappeared_devices": disappeared_ips,
                        "total_found": len(discovered_records),
                    }
                )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.exception("Discovery scan error")
            self.state["last_error"] = str(exc)
        finally:
            self.state["running"] = False
            self.state["completed_at"] = datetime.now(timezone.utc).isoformat()
