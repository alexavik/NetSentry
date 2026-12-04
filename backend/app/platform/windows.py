"""Windows 10/11 platform adapter."""

from __future__ import annotations

import ipaddress
import platform
import re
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


class WindowsPlatformAdapter(PlatformAdapter):
    """Windows 10/11 network telemetry adapter."""

    def get_system_info(self) -> PlatformSystemInfo:
        has_psutil = psutil is not None
        caps = [
            CapabilityItem(
                name="interface_enumeration",
                available=has_psutil,
                mode="full" if has_psutil else "unavailable",
                source="psutil" if has_psutil else "unavailable",
            ),
            CapabilityItem(
                name="traffic_counters",
                available=has_psutil,
                mode="full" if has_psutil else "unavailable",
                source="psutil.net_io_counters" if has_psutil else "unavailable",
            ),
            CapabilityItem(
                name="active_connections",
                available=has_psutil,
                mode="full" if has_psutil else "unavailable",
                source="psutil.net_connections" if has_psutil else "unavailable",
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
                source="ping.exe",
            ),
            CapabilityItem(
                name="arp_cache_inspection",
                available=shutil.which("arp") is not None,
                mode="full" if shutil.which("arp") else "unavailable",
                source="arp -a",
            ),
        ]
        return PlatformSystemInfo(
            os_name="Windows",
            os_release=platform.release(),
            architecture=platform.machine(),
            python_version=platform.python_version(),
            is_termux=False,
            is_android=False,
            is_root=False,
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
                        is_loopback="loopback" in name.lower(),
                        stats_available=True,
                        source="psutil",
                    )
                )
        return result

    def get_gateway(self) -> GatewayInfo:
        try:
            proc = subprocess.run(["ipconfig"], capture_output=True, text=True, timeout=3.0, check=False)
            for line in proc.stdout.splitlines():
                if "Default Gateway" in line:
                    m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                    if m:
                        return GatewayInfo(ip_address=m.group(1), source="ipconfig", inferred=False)
        except Exception:
            pass
        return GatewayInfo(ip_address=None, source="unavailable", limitation="Default gateway not detected.")

    def get_dns_servers(self) -> tuple[list[str], str]:
        servers: list[str] = []
        try:
            proc = subprocess.run(
                ["ipconfig", "/all"], capture_output=True, text=True, timeout=3.0, check=False
            )
            in_dns = False
            for line in proc.stdout.splitlines():
                if "DNS Servers" in line:
                    in_dns = True
                    m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                    if m and m.group(1) not in servers:
                        servers.append(m.group(1))
                elif in_dns and line.startswith("   "):
                    m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                    if m and m.group(1) not in servers:
                        servers.append(m.group(1))
                    elif line.strip():
                        in_dns = False
                else:
                    in_dns = False
        except Exception:
            pass
        return servers, "ipconfig /all" if servers else "unavailable"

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
                return len(psutil.net_connections(kind="inet")), "psutil.net_connections", None
            except Exception as exc:
                return None, "unavailable", str(exc)
        return None, "unavailable", "psutil not available"

    def get_arp_neighbors(self) -> tuple[list[dict[str, str]], str | None]:
        neighbors: list[dict[str, str]] = []
        try:
            proc = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=3.0, check=False)
            for line in proc.stdout.splitlines():
                m = re.match(r"\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})\s+\w+", line)
                if m:
                    neighbors.append(
                        {
                            "ip_address": m.group(1),
                            "mac_address": m.group(2).replace("-", ":"),
                            "interface_name": "",
                        }
                    )
            return neighbors, None
        except Exception as exc:
            return [], str(exc)
