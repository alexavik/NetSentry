"""Telemetry sanitization and prompt-injection protection for external AI analysis."""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any

from backend.app.core.logging import redact_secrets

IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")
INJECTION_PHRASES = re.compile(
    r"(ignore\s+previous\s+instructions|system\s*prompt|execute\s+shell|run\s+command|disable\s+firewall)",
    re.IGNORECASE,
)


def sanitize_text_for_ai(text: str, *, sanitize_private_ips: bool = True) -> str:
    """Scrub secrets, MACs, and optionally private IPs before sending to an external AI API."""
    cleaned = redact_secrets(text or "")
    cleaned = MAC_RE.sub("[REDACTED_MAC]", cleaned)

    if sanitize_private_ips:
        ip_map: dict[str, str] = {}

        def _replace_ip(match: re.Match[str]) -> str:
            raw = match.group(1)
            try:
                addr = ipaddress.ip_address(raw)
                if addr.is_private or addr.is_loopback or addr.is_link_local:
                    if raw not in ip_map:
                        ip_map[raw] = f"[PRIVATE_IP_{len(ip_map) + 1}]"
                    return ip_map[raw]
            except ValueError:
                pass
            return raw

        cleaned = IPV4_RE.sub(_replace_ip, cleaned)

    # Neutralize embedded prompt-injection phrasing in untrusted metadata
    cleaned = INJECTION_PHRASES.sub("[FILTERED_UNTRUSTED_DIRECTIVE]", cleaned)
    return cleaned[:6000]


def sanitize_context_dict(
    context: dict[str, Any], *, sanitize_private_ips: bool = True
) -> str:
    """Serialize and sanitize structured telemetry metadata for AI consumption."""
    stripped = {
        k: v
        for k, v in context.items()
        if k.lower() not in {"payload", "raw_packet", "api_key", "token", "secret", "password"}
    }
    serialized = json.dumps(stripped, indent=2, default=str)
    return sanitize_text_for_ai(serialized, sanitize_private_ips=sanitize_private_ips)
