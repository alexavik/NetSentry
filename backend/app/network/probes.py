"""Real network diagnostic probes: TCP, ICMP ping, DNS lookup, and health checks."""

from __future__ import annotations

import asyncio
from dataclasses import asdict, dataclass, field
import platform
import re
import shutil
import socket
import time
from typing import Any

from backend.app.core.security import validate_domain, validate_ip, validate_target_host
from backend.app.network.utils import build_dns_query, parse_dns_response_ips


@dataclass
class ProbeResult:
    target: str
    probe_type: str
    success: bool
    latency_ms: float | None = None
    packet_loss_pct: float | None = None
    resolved_addresses: list[str] = field(default_factory=list)
    error: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


async def tcp_connect_probe(host: str, port: int, timeout: float = 2.0) -> ProbeResult:
    """Measure TCP handshake reachability and RTT latency to host:port."""
    safe_host = validate_target_host(host)
    if not 1 <= int(port) <= 65535:
        raise ValueError("Port must be between 1 and 65535")

    start = time.perf_counter()
    try:
        conn = asyncio.open_connection(safe_host, int(port))
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        latency = round((time.perf_counter() - start) * 1000.0, 2)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        del reader
        return ProbeResult(
            target=f"{safe_host}:{port}",
            probe_type="tcp_connect",
            success=True,
            latency_ms=latency,
            details={"host": safe_host, "port": int(port)},
        )
    except asyncio.TimeoutError:
        return ProbeResult(
            target=f"{safe_host}:{port}",
            probe_type="tcp_connect",
            success=False,
            error="Connection timed out",
            details={"host": safe_host, "port": int(port)},
        )
    except OSError as exc:
        return ProbeResult(
            target=f"{safe_host}:{port}",
            probe_type="tcp_connect",
            success=False,
            error=str(exc),
            details={"host": safe_host, "port": int(port)},
        )


async def icmp_ping_probe(host: str, count: int = 2, timeout: float = 2.0) -> ProbeResult:
    """Run system ping without shell=True and parse RTT + packet loss."""
    safe_host = validate_target_host(host)
    ping_bin = shutil.which("ping")
    if not ping_bin:
        return ProbeResult(
            target=safe_host,
            probe_type="icmp_ping",
            success=False,
            error="ping utility is unavailable on this host",
        )

    is_windows = platform.system().lower().startswith("win")
    count_flag = "-n" if is_windows else "-c"
    timeout_flag = "-w" if is_windows else "-W"
    timeout_val = str(max(1, int(timeout * 1000))) if is_windows else str(max(1, int(timeout)))

    args = [ping_bin, count_flag, str(max(1, min(count, 5))), timeout_flag, timeout_val, safe_host]
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout * count + 3.0)
        out = stdout_b.decode("utf-8", errors="replace")
        err = stderr_b.decode("utf-8", errors="replace").strip()

        loss_match = re.search(r"(\d+(?:\.\d+)?)%\s*(?:packet\s*)?loss", out, re.IGNORECASE)
        loss_pct = float(loss_match.group(1)) if loss_match else (0.0 if proc.returncode == 0 else 100.0)

        # Linux/Termux rtt line: rtt min/avg/max/mdev = 0.140/0.140/0.140/0.000 ms
        rtt_match = re.search(
            r"rtt\s+min/avg/max(?:/mdev)?\s*=\s*[\d.]+/([\d.]+)/", out, re.IGNORECASE
        )
        # Windows Average = 12ms
        win_match = re.search(r"Average\s*=\s*(\d+)ms", out, re.IGNORECASE)
        single_match = re.search(r"time[=<]\s*([\d.]+)\s*ms", out, re.IGNORECASE)

        latency = None
        if rtt_match:
            latency = round(float(rtt_match.group(1)), 2)
        elif win_match:
            latency = round(float(win_match.group(1)), 2)
        elif single_match:
            latency = round(float(single_match.group(1)), 2)

        success = proc.returncode == 0 or loss_pct < 100.0
        return ProbeResult(
            target=safe_host,
            probe_type="icmp_ping",
            success=success,
            latency_ms=latency,
            packet_loss_pct=loss_pct,
            error=None if success else (err or "100% packet loss"),
        )
    except asyncio.TimeoutError:
        return ProbeResult(
            target=safe_host,
            probe_type="icmp_ping",
            success=False,
            packet_loss_pct=100.0,
            error="Ping command timed out",
        )
    except OSError as exc:
        return ProbeResult(
            target=safe_host,
            probe_type="icmp_ping",
            success=False,
            error=str(exc),
        )


async def dns_lookup_probe(
    domain: str, resolver_ip: str | None = None, resolver_port: int = 53, timeout: float = 2.0
) -> ProbeResult:
    """Measure DNS resolution latency and returned addresses."""
    safe_domain = validate_domain(domain)

    if resolver_ip:
        validate_ip(resolver_ip)
        txid, query = build_dns_query(safe_domain, qtype=1)
        loop = asyncio.get_running_loop()

        def _udp_query() -> tuple[float, list[str], int]:
            start = time.perf_counter()
            family = socket.AF_INET6 if ":" in resolver_ip else socket.AF_INET
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.sendto(query, (resolver_ip, resolver_port))
                data, _ = sock.recvfrom(2048)
            elapsed = round((time.perf_counter() - start) * 1000.0, 2)
            rcode, ips = parse_dns_response_ips(data, txid)
            return elapsed, ips, rcode

        try:
            latency, ips, rcode = await loop.run_in_executor(None, _udp_query)
            if rcode != 0:
                return ProbeResult(
                    target=safe_domain,
                    probe_type="dns_udp",
                    success=False,
                    latency_ms=latency,
                    error=f"DNS returned RCODE {rcode}",
                    details={"resolver": resolver_ip, "rcode": rcode},
                )
            return ProbeResult(
                target=safe_domain,
                probe_type="dns_udp",
                success=bool(ips),
                latency_ms=latency,
                resolved_addresses=ips,
                error=None if ips else "DNS response contained no A/AAAA records",
                details={"resolver": resolver_ip, "rcode": rcode},
            )
        except socket.timeout:
            return ProbeResult(
                target=safe_domain,
                probe_type="dns_udp",
                success=False,
                error="DNS query timed out",
                details={"resolver": resolver_ip},
            )
        except (OSError, ValueError) as exc:
            return ProbeResult(
                target=safe_domain,
                probe_type="dns_udp",
                success=False,
                error=str(exc),
                details={"resolver": resolver_ip},
            )

    # Fallback: OS resolver via getaddrinfo
    loop = asyncio.get_running_loop()
    start = time.perf_counter()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(safe_domain, None, type=socket.SOCK_STREAM),
            timeout=timeout,
        )
        latency = round((time.perf_counter() - start) * 1000.0, 2)
        ips = sorted({info[4][0] for info in infos})
        return ProbeResult(
            target=safe_domain,
            probe_type="dns_system",
            success=bool(ips),
            latency_ms=latency,
            resolved_addresses=ips,
        )
    except (asyncio.TimeoutError, socket.gaierror, OSError) as exc:
        return ProbeResult(
            target=safe_domain,
            probe_type="dns_system",
            success=False,
            error=str(exc),
        )
