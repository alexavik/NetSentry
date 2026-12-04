"""Android Termux non-root platform adapter with honest capability detection."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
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


def _run_cmd(args: list[str], timeout: float = 2.5) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, "", str(exc)


def _can_read(path: str) -> bool:
    try:
        with open(path, "r", encoding="utf-8"):
            return True
    except OSError:
        return False


def _netmask_to_prefix(mask: str) -> int | None:
    try:
        return ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
    except ValueError:
        return None


class TermuxPlatformAdapter(PlatformAdapter):
    """Non-root Android Termux adapter using permitted commands and socket fallbacks."""

    def __init__(self) -> None:
        self.prefix = Path(os.getenv("PREFIX", "/data/data/com.termux/files/usr"))

    def _is_root(self) -> bool:
        try:
            return os.geteuid() == 0
        except AttributeError:
            return False

    def get_system_info(self) -> PlatformSystemInfo:
        is_root = self._is_root()
        proc_net_dev_ok = _can_read("/proc/net/dev")
        proc_net_tcp_ok = _can_read("/proc/net/tcp")
        proc_net_arp_ok = _can_read("/proc/net/arp")
        proc_net_route_ok = _can_read("/proc/net/route")
        ping_ok = shutil.which("ping") is not None
        ifconfig_ok = shutil.which("ifconfig") is not None

        caps = [
            CapabilityItem(
                name="interface_enumeration",
                available=ifconfig_ok,
                mode="limited" if ifconfig_ok and not proc_net_dev_ok else ("full" if ifconfig_ok else "unavailable"),
                source="ifconfig / UDP socket fallback" if ifconfig_ok else "UDP socket fallback",
                reason=None if proc_net_dev_ok else "Interface byte statistics restricted (/proc/net/dev Permission denied); addresses and status available via ifconfig.",
            ),
            CapabilityItem(
                name="traffic_counters",
                available=proc_net_dev_ok,
                mode="full" if proc_net_dev_ok else "unavailable",
                source="/proc/net/dev" if proc_net_dev_ok else "unavailable",
                reason=None if proc_net_dev_ok else "Android SELinux blocks non-root access to /proc/net/dev and /sys/class/net statistics.",
            ),
            CapabilityItem(
                name="active_connections",
                available=proc_net_tcp_ok,
                mode="full" if proc_net_tcp_ok else "unavailable",
                source="/proc/net/tcp" if proc_net_tcp_ok else "unavailable",
                reason=None if proc_net_tcp_ok else "Socket table (/proc/net/tcp and netlink ss) is restricted in non-root Android.",
            ),
            CapabilityItem(
                name="dns_monitoring",
                available=True,
                mode="full",
                source="Application UDP/socket DNS probes",
                reason=None,
            ),
            CapabilityItem(
                name="tcp_connectivity_probes",
                available=True,
                mode="full",
                source="Python asyncio TCP connect probes",
                reason=None,
            ),
            CapabilityItem(
                name="icmp_latency_ping",
                available=ping_ok,
                mode="full" if ping_ok else "unavailable",
                source="ping CLI" if ping_ok else "unavailable",
                reason=None if ping_ok else "ping binary not found in PATH.",
            ),
            CapabilityItem(
                name="arp_cache_inspection",
                available=proc_net_arp_ok,
                mode="full" if proc_net_arp_ok else "unavailable",
                source="/proc/net/arp" if proc_net_arp_ok else "unavailable",
                reason=None if proc_net_arp_ok else "ARP neighbor cache (/proc/net/arp & netlink) denied without root; local discovery uses conservative TCP probes.",
            ),
            CapabilityItem(
                name="gateway_routing_table",
                available=proc_net_route_ok,
                mode="full" if proc_net_route_ok else "limited",
                source="/proc/net/route" if proc_net_route_ok else "Subnet .1 candidate probe",
                reason=None if proc_net_route_ok else "Kernel route table restricted; gateway is verified via probe on active subnet candidate.",
            ),
            CapabilityItem(
                name="raw_packet_capture",
                available=is_root,
                mode="full" if is_root else "unavailable",
                source="AF_PACKET" if is_root else "unavailable",
                reason=None if is_root else "Raw packet capture requires root/CAP_NET_RAW and is disabled in non-root Termux mode.",
            ),
        ]

        return PlatformSystemInfo(
            os_name="Android (Termux)",
            os_release=platform.release(),
            architecture=platform.machine(),
            python_version=platform.python_version(),
            is_termux=True,
            is_android=True,
            is_root=is_root,
            hostname=socket.gethostname(),
            capabilities=caps,
        )

    def get_interfaces(self) -> list[InterfaceInfo]:
        interfaces: list[InterfaceInfo] = []
        proc_net_dev_ok = _can_read("/proc/net/dev")

        if shutil.which("ifconfig"):
            rc, out, _ = _run_cmd(["ifconfig", "-a"])
            if rc == 0 and out.strip():
                blocks = re.split(r"\n(?=[A-Za-z0-9_.-]+:\s+flags=)", out.strip())
                for block in blocks:
                    header = re.match(r"^([A-Za-z0-9_.-]+):\s+flags=\d+<([^>]*)>(?:\s+mtu\s+(\d+))?", block)
                    if not header:
                        continue
                    name = header.group(1)
                    flags = header.group(2).split(",")
                    mtu = int(header.group(3)) if header.group(3) else None
                    status = "up" if "UP" in flags and "RUNNING" in flags else ("up" if "UP" in flags else "down")
                    is_loopback = "LOOPBACK" in flags or name == "lo"

                    ipv4_list = re.findall(r"\binet\s+(\d+\.\d+\.\d+\.\d+)", block)
                    netmask_match = re.search(r"\bnetmask\s+(\d+\.\d+\.\d+\.\d+)", block)
                    ipv6_list = re.findall(r"\binet6\s+([0-9a-fA-F:]+)", block)
                    mac_match = re.search(r"\bether\s+([0-9a-fA-F:]{17})", block)

                    subnet_cidr = None
                    if ipv4_list and netmask_match:
                        prefix = _netmask_to_prefix(netmask_match.group(1))
                        if prefix is not None:
                            net = ipaddress.IPv4Network(f"{ipv4_list[0]}/{prefix}", strict=False)
                            subnet_cidr = str(net)

                    interfaces.append(
                        InterfaceInfo(
                            name=name,
                            status=status,
                            ipv4_addresses=ipv4_list,
                            ipv6_addresses=ipv6_list,
                            mac_address=mac_match.group(1) if mac_match else None,
                            mtu=mtu,
                            subnet_cidr=subnet_cidr,
                            is_loopback=is_loopback,
                            stats_available=proc_net_dev_ok,
                            source="ifconfig",
                        )
                    )

        if not interfaces:
            # Pure socket fallback: determine primary outbound local IP
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.connect(("8.8.8.8", 80))
                    local_ip = s.getsockname()[0]
                net = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
                interfaces.append(
                    InterfaceInfo(
                        name="primary",
                        status="up",
                        ipv4_addresses=[local_ip],
                        subnet_cidr=str(net),
                        is_loopback=False,
                        stats_available=False,
                        source="udp_socket_fallback",
                    )
                )
            except OSError:
                pass
            interfaces.append(
                InterfaceInfo(
                    name="lo",
                    status="up",
                    ipv4_addresses=["127.0.0.1"],
                    subnet_cidr="127.0.0.0/8",
                    is_loopback=True,
                    stats_available=False,
                    source="loopback_fallback",
                )
            )
        return interfaces

    def get_gateway(self) -> GatewayInfo:
        # Try /proc/net/route if permitted
        if _can_read("/proc/net/route"):
            try:
                with open("/proc/net/route", "r", encoding="utf-8") as fh:
                    for line in fh.read().splitlines()[1:]:
                        parts = line.split()
                        if len(parts) >= 3 and parts[1] == "00000000":
                            gw_hex = parts[2]
                            gw_bytes = bytes.fromhex(gw_hex)
                            gw_ip = ".".join(str(b) for b in reversed(gw_bytes))
                            return GatewayInfo(
                                ip_address=gw_ip,
                                interface_name=parts[0],
                                source="/proc/net/route",
                                inferred=False,
                            )
            except (OSError, ValueError):
                pass

        # Inferred candidate from primary non-loopback interface subnet
        for iface in self.get_interfaces():
            if not iface.is_loopback and iface.status == "up" and iface.subnet_cidr:
                try:
                    net = ipaddress.IPv4Network(iface.subnet_cidr, strict=False)
                    candidate = str(next(net.hosts(), ""))
                    if candidate:
                        return GatewayInfo(
                            ip_address=candidate,
                            interface_name=iface.name,
                            source="inferred_subnet_gateway",
                            inferred=True,
                            limitation="Kernel routing table (/proc/net/route & netlink) denied in non-root Android; showing primary subnet .1 gateway candidate.",
                        )
                except ValueError:
                    continue

        return GatewayInfo(
            ip_address=None,
            source="unavailable",
            inferred=False,
            limitation="No active non-loopback interface or route table accessible.",
        )

    def get_dns_servers(self) -> tuple[list[str], str]:
        servers: list[str] = []
        sources: list[str] = []

        for resolv in [self.prefix / "etc" / "resolv.conf", Path("/etc/resolv.conf")]:
            if resolv.exists():
                try:
                    for line in resolv.read_text(encoding="utf-8").splitlines():
                        line = line.strip()
                        if line.startswith("nameserver"):
                            parts = line.split()
                            if len(parts) >= 2 and parts[1] not in servers:
                                servers.append(parts[1])
                    if servers:
                        sources.append(str(resolv))
                        break
                except OSError:
                    continue

        if shutil.which("getprop"):
            for prop in ("net.dns1", "net.dns2", "net.dns3"):
                rc, out, _ = _run_cmd(["getprop", prop], timeout=1.0)
                val = out.strip()
                if rc == 0 and val and val not in servers:
                    servers.append(val)
                    if "getprop" not in sources:
                        sources.append("getprop")

        return servers, ", ".join(sources) if sources else "unavailable"

    def get_traffic_counters(self, interface_name: str | None = None) -> TrafficCounterSnapshot:
        if _can_read("/proc/net/dev"):
            try:
                per_iface: dict[str, dict[str, int]] = {}
                total_rx = 0
                total_tx = 0
                total_rx_pkt = 0
                total_tx_pkt = 0
                with open("/proc/net/dev", "r", encoding="utf-8") as fh:
                    for line in fh.read().splitlines()[2:]:
                        if ":" not in line:
                            continue
                        name, rest = line.split(":", 1)
                        name = name.strip()
                        cols = rest.split()
                        if len(cols) < 10:
                            continue
                        rx_bytes, rx_pkts = int(cols[0]), int(cols[1])
                        tx_bytes, tx_pkts = int(cols[8]), int(cols[9])
                        per_iface[name] = {
                            "bytes_recv": rx_bytes,
                            "packets_recv": rx_pkts,
                            "bytes_sent": tx_bytes,
                            "packets_sent": tx_pkts,
                        }
                        if interface_name is None and name != "lo":
                            total_rx += rx_bytes
                            total_tx += tx_bytes
                            total_rx_pkt += rx_pkts
                            total_tx_pkt += tx_pkts
                if interface_name and interface_name in per_iface:
                    d = per_iface[interface_name]
                    return TrafficCounterSnapshot(
                        available=True,
                        bytes_sent=d["bytes_sent"],
                        bytes_recv=d["bytes_recv"],
                        packets_sent=d["packets_sent"],
                        packets_recv=d["packets_recv"],
                        per_interface=per_iface,
                        source="/proc/net/dev",
                    )
                return TrafficCounterSnapshot(
                    available=True,
                    bytes_sent=total_tx,
                    bytes_recv=total_rx,
                    packets_sent=total_tx_pkt,
                    packets_recv=total_rx_pkt,
                    per_interface=per_iface,
                    source="/proc/net/dev",
                )
            except OSError:
                pass

        return TrafficCounterSnapshot(
            available=False,
            source="unavailable",
            limitation="Interface byte counters (/proc/net/dev and /sys/class/net) are blocked by Android SELinux in non-root mode. Live monitoring tracks probe latency, packet loss, and DNS resolution instead.",
        )

    def get_active_connection_count(self) -> tuple[int | None, str, str | None]:
        total = 0
        any_ok = False
        for path in ("/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp"):
            if _can_read(path):
                try:
                    with open(path, "r", encoding="utf-8") as fh:
                        lines = fh.read().splitlines()
                        total += max(0, len(lines) - 1)
                        any_ok = True
                except OSError:
                    pass
        if any_ok:
            return total, "/proc/net/tcp+udp", None
        return (
            None,
            "unavailable",
            "Active OS socket count unavailable in non-root Android (/proc/net/tcp and netlink sockets denied).",
        )

    def get_arp_neighbors(self) -> tuple[list[dict[str, str]], str | None]:
        if _can_read("/proc/net/arp"):
            neighbors: list[dict[str, str]] = []
            try:
                with open("/proc/net/arp", "r", encoding="utf-8") as fh:
                    for line in fh.read().splitlines()[1:]:
                        cols = line.split()
                        if len(cols) >= 6 and cols[3] != "00:00:00:00:00:00":
                            neighbors.append(
                                {
                                    "ip_address": cols[0],
                                    "mac_address": cols[3],
                                    "interface_name": cols[5],
                                }
                            )
                return neighbors, None
            except OSError:
                pass
        return [], "ARP cache (/proc/net/arp) permission denied in non-root Android."
