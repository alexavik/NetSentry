"""Desktop Linux platform adapter using psutil and /proc/net fallbacks."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import platform
import shutil
import socket
import subprocess

from backend.app.platform.base import (
    CapabilityItem,
    GatewayInfo,
    InterfaceInfo,
    PlatformAdapter,
    PlatformSystemInfo,
    TrafficCounterSnapshot,
)

try:
    import psutil  # type: ignore
except ImportError:
    psutil = None


class LinuxPlatformAdapter(PlatformAdapter):
    """Standard Linux distribution adapter."""

    def _is_root(self) -> bool:
        try:
            return os.geteuid() == 0
        except AttributeError:
            return False

    def get_system_info(self) -> PlatformSystemInfo:
        has_psutil = psutil is not None
        is_root = self._is_root()
        caps = [
            CapabilityItem(
                name="interface_enumeration",
                available=True,
                mode="full" if has_psutil else "limited",
                source="psutil" if has_psutil else "ip/proc",
            ),
            CapabilityItem(
                name="traffic_counters",
                available=has_psutil or Path("/proc/net/dev").exists(),
                mode="full",
                source="psutil.net_io_counters" if has_psutil else "/proc/net/dev",
            ),
            CapabilityItem(
                name="active_connections",
                available=has_psutil or Path("/proc/net/tcp").exists(),
                mode="full" if is_root else "limited",
                source="psutil.net_connections" if has_psutil else "/proc/net/tcp",
                reason=None if is_root else "PID/process details for other users' sockets require root.",
            ),
            CapabilityItem(
                name="dns_monitoring",
                available=True,
                mode="full",
                source="Application UDP/socket DNS probes",
            ),
            CapabilityItem(
                name="tcp_connectivity_probes",
                available=True,
                mode="full",
                source="Python asyncio TCP connect probes",
            ),
            CapabilityItem(
                name="icmp_latency_ping",
                available=shutil.which("ping") is not None,
                mode="full" if shutil.which("ping") else "unavailable",
                source="ping CLI",
            ),
            CapabilityItem(
                name="arp_cache_inspection",
                available=Path("/proc/net/arp").exists(),
                mode="full",
                source="/proc/net/arp",
            ),
            CapabilityItem(
                name="raw_packet_capture",
                available=is_root,
                mode="full" if is_root else "unavailable",
                source="AF_PACKET" if is_root else "unavailable",
                reason=None if is_root else "Requires root or CAP_NET_RAW.",
            ),
        ]
        return PlatformSystemInfo(
            os_name="Linux",
            os_release=platform.release(),
            architecture=platform.machine(),
            python_version=platform.python_version(),
            is_termux=False,
            is_android=False,
            is_root=is_root,
            hostname=socket.gethostname(),
            capabilities=caps,
        )

    def get_interfaces(self) -> list[InterfaceInfo]:
        result: list[InterfaceInfo] = []
        if psutil is not None:
            addrs = psutil.net_if_addrs()
            stats = psutil.net_if_stats()
            for name, addr_list in addrs.items():
                ipv4: list[str] = []
                ipv6: list[str] = []
                mac = None
                subnet = None
                for addr in addr_list:
                    if addr.family == socket.AF_INET:
                        ipv4.append(addr.address)
                        if addr.netmask and not subnet:
                            try:
                                prefix = ipaddress.IPv4Network(f"0.0.0.0/{addr.netmask}").prefixlen
                                subnet = str(ipaddress.IPv4Network(f"{addr.address}/{prefix}", strict=False))
                            except ValueError:
                                pass
                    elif addr.family == socket.AF_INET6:
                        ipv6.append(addr.address.split("%")[0])
                    elif getattr(psutil, "AF_LINK", -1) == addr.family:
                        mac = addr.address
                st = stats.get(name)
                result.append(
                    InterfaceInfo(
                        name=name,
                        status="up" if (st and st.isup) else "down",
                        ipv4_addresses=ipv4,
                        ipv6_addresses=ipv6,
                        mac_address=mac,
                        mtu=st.mtu if st else None,
                        subnet_cidr=subnet,
                        is_loopback=name == "lo",
                        stats_available=True,
                        source="psutil",
                    )
                )
        return result

    def get_gateway(self) -> GatewayInfo:
        try:
            with open("/proc/net/route", "r", encoding="utf-8") as fh:
                for line in fh.read().splitlines()[1:]:
                    parts = line.split()
                    if len(parts) >= 3 and parts[1] == "00000000":
                        gw_ip = ".".join(str(b) for b in reversed(bytes.fromhex(parts[2])))
                        return GatewayInfo(
                            ip_address=gw_ip,
                            interface_name=parts[0],
                            source="/proc/net/route",
                            inferred=False,
                        )
        except (OSError, ValueError):
            pass
        return GatewayInfo(ip_address=None, source="unavailable", limitation="Default gateway not found.")

    def get_dns_servers(self) -> tuple[list[str], str]:
        servers: list[str] = []
        resolv = Path("/etc/resolv.conf")
        if resolv.exists():
            try:
                for line in resolv.read_text(encoding="utf-8").splitlines():
                    line = line.strip()
                    if line.startswith("nameserver"):
                        parts = line.split()
                        if len(parts) >= 2 and parts[1] not in servers:
                            servers.append(parts[1])
            except OSError:
                pass
        return servers, "/etc/resolv.conf" if servers else "unavailable"

    def get_traffic_counters(self, interface_name: str | None = None) -> TrafficCounterSnapshot:
        if psutil is not None:
            per_nic = psutil.net_io_counters(pernic=True)
            per_iface = {
                name: {
                    "bytes_sent": c.bytes_sent,
                    "bytes_recv": c.bytes_recv,
                    "packets_sent": c.packets_sent,
                    "packets_recv": c.packets_recv,
                }
                for name, c in per_nic.items()
            }
            if interface_name and interface_name in per_iface:
                d = per_iface[interface_name]
                return TrafficCounterSnapshot(
                    available=True,
                    bytes_sent=d["bytes_sent"],
                    bytes_recv=d["bytes_recv"],
                    packets_sent=d["packets_sent"],
                    packets_recv=d["packets_recv"],
                    per_interface=per_iface,
                    source="psutil",
                )
            tot = psutil.net_io_counters(pernic=False)
            return TrafficCounterSnapshot(
                available=True,
                bytes_sent=tot.bytes_sent,
                bytes_recv=tot.bytes_recv,
                packets_sent=tot.packets_sent,
                packets_recv=tot.packets_recv,
                per_interface=per_iface,
                source="psutil",
            )
        return TrafficCounterSnapshot(available=False, source="unavailable", limitation="psutil not installed")

    def get_active_connection_count(self) -> tuple[int | None, str, str | None]:
        if psutil is not None:
            try:
                conns = psutil.net_connections(kind="inet")
                return len(conns), "psutil.net_connections", None
            except Exception as exc:
                return None, "unavailable", str(exc)
        return None, "unavailable", "psutil not available"

    def get_arp_neighbors(self) -> tuple[list[dict[str, str]], str | None]:
        neighbors: list[dict[str, str]] = []
        try:
            with open("/proc/net/arp", "r", encoding="utf-8") as fh:
                for line in fh.read().splitlines()[1:]:
                    cols = line.split()
                    if len(cols) >= 6 and cols[3] != "00:00:00:00:00:00":
                        neighbors.append(
                            {"ip_address": cols[0], "mac_address": cols[3], "interface_name": cols[5]}
                        )
            return neighbors, None
        except OSError as exc:
            # Fallback to ip neigh
            if shutil.which("ip"):
                try:
                    proc = subprocess.run(["ip", "neigh"], capture_output=True, text=True, timeout=2.0, check=False)
                    for line in proc.stdout.splitlines():
                        parts = line.split()
                        if "lladdr" in parts:
                            idx = parts.index("lladdr")
                            neighbors.append(
                                {
                                    "ip_address": parts[0],
                                    "mac_address": parts[idx + 1],
                                    "interface_name": parts[2] if len(parts) > 2 else "",
                                }
                            )
                    return neighbors, None
                except Exception:
                    pass
            return [], str(exc)
