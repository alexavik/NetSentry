"""Security validation, subnet scoping, path traversal protection, and rate limiting."""

from __future__ import annotations

from collections import defaultdict, deque
import hmac
import ipaddress
from pathlib import Path
import re
import time
from urllib.parse import urlparse

from backend.app.core.exceptions import RateLimitError, SecurityScopeError, ValidationError

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)
HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[a-zA-Z0-9](?:[a-zA-Z0-9\-.]{0,251}[a-zA-Z0-9])?$"
)


def validate_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Validate and parse an IPv4 or IPv6 address."""
    raw = (value or "").strip()
    if not raw or len(raw) > 64:
        raise ValidationError("Invalid IP address format.")
    try:
        return ipaddress.ip_address(raw)
    except ValueError as exc:
        raise ValidationError(f"Invalid IP address: {raw}") from exc


def is_private_or_local_ip(ip_str: str) -> bool:
    """Return True if the IP is private, loopback, link-local, multicast, or reserved."""
    addr = validate_ip(ip_str)
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def validate_authorized_subnet(
    cidr: str, *, max_hosts: int = 256
) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Validate that a subnet is strictly a bounded local/private network.

    Refuses public IP ranges and overly broad networks to enforce authorized-only
    local discovery.
    """
    raw = (cidr or "").strip()
    if not raw or "/" not in raw:
        raise ValidationError("Subnet must be specified in CIDR notation (e.g., 192.168.1.0/24).")
    try:
        network = ipaddress.ip_network(raw, strict=False)
    except ValueError as exc:
        raise ValidationError(f"Malformed subnet CIDR: {raw}") from exc

    if isinstance(network, ipaddress.IPv4Network):
        if network.prefixlen < 22:
            raise SecurityScopeError(
                "Subnet prefix is too broad; minimum allowed IPv4 prefix length is /22."
            )
        allowed_roots = (
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16"),
            ipaddress.ip_network("127.0.0.0/8"),
            ipaddress.ip_network("169.254.0.0/16"),
        )
        if not any(network.subnet_of(root) for root in allowed_roots):
            raise SecurityScopeError(
                "Public IP range discovery is prohibited. Only private/local subnets (RFC1918, loopback, link-local) are permitted."
            )
    else:
        if network.prefixlen < 120:
            raise SecurityScopeError(
                "Subnet prefix is too broad; minimum allowed IPv6 prefix length is /120."
            )
        if not (network.is_private or network.is_loopback or network.is_link_local):
            raise SecurityScopeError(
                "Public IPv6 range discovery is prohibited. Only private/local subnets are permitted."
            )

    host_count = max(0, network.num_addresses - (2 if network.version == 4 and network.prefixlen < 31 else 0))
    if host_count > max_hosts:
        raise SecurityScopeError(
            f"Subnet contains {host_count} hosts, exceeding configured safety cap of {max_hosts}."
        )
    return network


def validate_domain(domain: str) -> str:
    """Validate a public domain name safely."""
    raw = (domain or "").strip().lower().rstrip(".")
    if not raw or not DOMAIN_RE.match(raw):
        raise ValidationError("Invalid domain name format.")
    return raw


def validate_target_host(host: str) -> str:
    """Validate a host target (IP or hostname) for diagnostic probes."""
    raw = (host or "").strip()
    if not raw:
        raise ValidationError("Target host is required.")
    try:
        validate_ip(raw)
        return raw
    except ValidationError:
        if HOSTNAME_RE.match(raw):
            return raw.lower()
        raise ValidationError(f"Invalid target hostname or IP: {raw}")


def validate_http_url(url: str) -> str:
    """Validate an HTTPS/HTTP endpoint URL."""
    raw = (url or "").strip()
    parsed = urlparse(raw)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValidationError("Endpoint must be a valid http:// or https:// URL.")
    return raw


def safe_resolve_path(base_dir: Path, filename: str) -> Path:
    """Resolve a filename strictly inside base_dir, blocking path traversal."""
    if not filename or "\x00" in filename:
        raise SecurityScopeError("Invalid filename.")
    clean_name = Path(filename).name
    if clean_name != filename or clean_name in {".", ".."}:
        raise SecurityScopeError("Path traversal attempt blocked.")
    base_resolved = base_dir.resolve()
    target = (base_resolved / clean_name).resolve()
    if not target.is_relative_to(base_resolved):
        raise SecurityScopeError("Resolved path escapes allowed directory.")
    return target


def mask_secret(secret: str | None) -> str:
    """Return a non-reversible masked representation of a secret."""
    if not secret:
        return ""
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:3]}...{secret[-4:]}"


def verify_api_token(provided: str | None, expected: str | None) -> bool:
    """Constant-time bearer/API token check."""
    if not expected:
        return False
    if not provided:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


class SlidingWindowRateLimiter:
    """Lightweight in-memory sliding-window rate limiter."""

    def __init__(self, max_calls: int, window_seconds: float) -> None:
        self.max_calls = max_calls
        self.window_seconds = window_seconds
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str) -> None:
        now = time.monotonic()
        bucket = self._buckets[key]
        cutoff = now - self.window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= self.max_calls:
            raise RateLimitError(
                f"Rate limit exceeded ({self.max_calls} requests per {int(self.window_seconds)}s)."
            )
        bucket.append(now)
