"""Network probes, discovery parsing, invalid subnet rejection, and fallback tests."""

from __future__ import annotations

import time

import pytest

from backend.app.core.exceptions import RateLimitError, SecurityScopeError, ValidationError
from backend.app.core.security import SlidingWindowRateLimiter, validate_authorized_subnet
from backend.app.network.probes import dns_lookup_probe, tcp_connect_probe


@pytest.mark.asyncio
async def test_tcp_probe_success_and_refused(local_tcp_server):
    host, port = local_tcp_server
    ok = await tcp_connect_probe(host, port, timeout=1.0)
    assert ok.success is True
    assert ok.latency_ms is not None and ok.latency_ms >= 0

    # Closed port on loopback
    closed = await tcp_connect_probe("127.0.0.1", 1, timeout=0.5)
    assert closed.success is False
    assert closed.error is not None


@pytest.mark.asyncio
async def test_dns_probe_success_and_timeout(local_dns_server):
    dns_host, dns_port = local_dns_server
    ok = await dns_lookup_probe("example.com", resolver_ip=dns_host, resolver_port=dns_port, timeout=1.0)
    assert ok.success is True
    assert "127.0.0.42" in ok.resolved_addresses
    assert ok.latency_ms is not None

    # Unreachable local port for UDP timeout
    fail = await dns_lookup_probe("example.com", resolver_ip="127.0.0.1", resolver_port=9, timeout=0.3)
    assert fail.success is False


def test_authorized_subnet_validation():
    assert str(validate_authorized_subnet("192.168.1.0/24")) == "192.168.1.0/24"
    assert str(validate_authorized_subnet("10.139.48.0/24")) == "10.139.48.0/24"

    with pytest.raises(SecurityScopeError):
        validate_authorized_subnet("8.8.8.0/24")  # public IP range blocked

    with pytest.raises(SecurityScopeError):
        validate_authorized_subnet("10.0.0.0/8")  # overly broad blocked

    with pytest.raises(ValidationError):
        validate_authorized_subnet("not-a-cidr")


def test_discovery_api_rejects_public_subnet_and_scans_loopback(client):
    bad = client.post("/api/network/discovery/start", json={"subnet_cidr": "1.1.1.0/24"})
    assert bad.status_code == 403
    assert bad.json()["error"] == "security_scope_error"

    ok = client.post("/api/network/discovery/start", json={"subnet_cidr": "127.0.0.0/30"})
    assert ok.status_code == 200

    for _ in range(25):
        st = client.get("/api/network/discovery/status").json()
        if not st["running"]:
            break
        time.sleep(0.15)

    assert st["running"] is False
    devs = client.get("/api/network/devices").json()
    assert devs["count"] >= 1


def test_rate_limiter_enforces_limit():
    limiter = SlidingWindowRateLimiter(max_calls=2, window_seconds=10.0)
    limiter.check("k")
    limiter.check("k")
    with pytest.raises(RateLimitError):
        limiter.check("k")
