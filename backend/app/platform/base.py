"""Base classes and data models for platform-specific network adapters."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class InterfaceInfo:
    name: str
    status: str  # up, down, unknown
    ipv4_addresses: list[str] = field(default_factory=list)
    ipv6_addresses: list[str] = field(default_factory=list)
    mac_address: str | None = None
    mtu: int | None = None
    subnet_cidr: str | None = None
    is_loopback: bool = False
    stats_available: bool = False
    source: str = "unknown"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TrafficCounterSnapshot:
    available: bool
    bytes_sent: int | None = None
    bytes_recv: int | None = None
    packets_sent: int | None = None
    packets_recv: int | None = None
    per_interface: dict[str, dict[str, int]] = field(default_factory=dict)
    source: str = "unavailable"
    limitation: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class GatewayInfo:
    ip_address: str | None
    interface_name: str | None = None
    reachable: bool | None = None
    source: str = "unavailable"
    inferred: bool = False
    limitation: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CapabilityItem:
    name: str
    available: bool
    mode: str  # full, limited, unavailable
    source: str
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PlatformSystemInfo:
    os_name: str
    os_release: str
    architecture: str
    python_version: str
    is_termux: bool
    is_android: bool
    is_root: bool
    hostname: str
    capabilities: list[CapabilityItem] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["capabilities"] = [c.to_dict() for c in self.capabilities]
        return data


class PlatformAdapter(ABC):
    """Abstract base for OS-specific network inspection."""

    @abstractmethod
    def get_system_info(self) -> PlatformSystemInfo:
        raise NotImplementedError

    @abstractmethod
    def get_interfaces(self) -> list[InterfaceInfo]:
        raise NotImplementedError

    @abstractmethod
    def get_gateway(self) -> GatewayInfo:
        raise NotImplementedError

    @abstractmethod
    def get_dns_servers(self) -> tuple[list[str], str]:
        raise NotImplementedError

    @abstractmethod
    def get_traffic_counters(self, interface_name: str | None = None) -> TrafficCounterSnapshot:
        raise NotImplementedError

    @abstractmethod
    def get_active_connection_count(self) -> tuple[int | None, str, str | None]:
        raise NotImplementedError

    @abstractmethod
    def get_arp_neighbors(self) -> tuple[list[dict[str, str]], str | None]:
        raise NotImplementedError
