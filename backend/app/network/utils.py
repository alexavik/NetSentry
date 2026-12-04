"""DNS wire helpers and conservative MAC OUI vendor lookup."""

from __future__ import annotations

import os
import socket
import struct

# Compact built-in OUI prefix lookup for common infrastructure/endpoint vendors
COMMON_OUI_VENDORS: dict[str, str] = {
    "00:0C:29": "VMware",
    "00:50:56": "VMware",
    "08:00:27": "Oracle VirtualBox",
    "52:54:00": "QEMU/KVM",
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "F0:9F:C2": "Ubiquiti",
    "78:8A:20": "Ubiquiti",
    "18:E8:29": "Ubiquiti",
    "3C:84:6A": "TP-Link",
    "50:C7:BF": "TP-Link",
    "C0:25:E9": "TP-Link",
    "00:1A:11": "Google",
    "F4:F5:D8": "Google",
    "00:17:88": "Philips Hue",
    "AC:BC:32": "Apple",
    "F0:18:98": "Apple",
    "28:CF:E9": "Apple",
    "3C:22:FB": "Apple",
    "00:15:5D": "Microsoft Hyper-V",
    "00:0E:C6": "ASIX Electronics",
    "48:2C:A0": "Xiaomi",
    "64:09:80": "Xiaomi",
    "D4:3D:7E": "Micro-Star (MSI)",
    "04:D9:F5": "ASUSTek",
    "2C:FD:A1": "ASUSTek",
    "00:E0:4C": "Realtek",
}


def lookup_mac_vendor(mac: str | None) -> str | None:
    """Return vendor name if OUI prefix is known, else None."""
    if not mac:
        return None
    normalized = mac.strip().upper().replace("-", ":")
    parts = normalized.split(":")
    if len(parts) < 3:
        return None
    prefix = ":".join(parts[:3])
    return COMMON_OUI_VENDORS.get(prefix)


def build_dns_query(domain: str, qtype: int = 1) -> tuple[int, bytes]:
    """Build a minimal RFC 1035 UDP DNS query packet (A=1 by default)."""
    txid = int.from_bytes(os.urandom(2), "big")
    flags = 0x0100  # standard query, recursion desired
    header = struct.pack("!HHHHHH", txid, flags, 1, 0, 0, 0)
    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii")
        for part in domain.strip(".").split(".")
        if part
    )
    question = labels + b"\x00" + struct.pack("!HH", qtype, 1)
    return txid, header + question


def parse_dns_response_ips(packet: bytes, expected_txid: int) -> tuple[int, list[str]]:
    """Parse rcode and IPv4/IPv6 answers from a raw DNS response packet."""
    if len(packet) < 12:
        raise ValueError("Truncated DNS response")
    txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if txid != expected_txid:
        raise ValueError("DNS transaction ID mismatch")
    rcode = flags & 0x000F

    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(packet, offset)
        offset += 4

    ips: list[str] = []
    for _ in range(ancount):
        offset = _skip_dns_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        rdata = packet[offset : offset + rdlength]
        offset += rdlength
        if rtype == 1 and len(rdata) == 4:
            ips.append(socket.inet_ntop(socket.AF_INET, rdata))
        elif rtype == 28 and len(rdata) == 16:
            ips.append(socket.inet_ntop(socket.AF_INET6, rdata))
    return rcode, ips


def _skip_dns_name(packet: bytes, offset: int) -> int:
    while offset < len(packet):
        length = packet[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            return offset + 2
        offset += 1 + length
    return offset
