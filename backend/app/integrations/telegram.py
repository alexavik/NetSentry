"""Optional Telegram alert notification adapter with deduplication and rate limiting."""

from __future__ import annotations

import time
from typing import Any

import httpx

from backend.app.ai.sanitizer import sanitize_text_for_ai
from backend.app.config.settings import AppSettings
from backend.app.core.security import SlidingWindowRateLimiter

SEVERITY_RANK = {
    "informational": 1,
    "low": 2,
    "medium": 3,
    "high": 4,
    "critical": 5,
}


class TelegramNotifier:
    """Sends severity-filtered, rate-limited, sanitized Telegram alerts."""

    def __init__(self, settings: AppSettings) -> None:
        self.settings = settings
        self.rate_limiter = SlidingWindowRateLimiter(max_calls=10, window_seconds=60.0)
        self._last_sent_by_key: dict[str, float] = {}

    def is_configured(self) -> bool:
        return bool(
            self.settings.telegram_enabled
            and self.settings.secrets.telegram_bot_token
            and self.settings.telegram_chat_id
        )

    def _meets_severity(self, severity: str) -> bool:
        min_rank = SEVERITY_RANK.get(self.settings.telegram_min_severity.lower(), 4)
        cur_rank = SEVERITY_RANK.get(severity.lower(), 1)
        return cur_rank >= min_rank

    async def notify_alert(self, alert: dict[str, Any]) -> dict[str, Any]:
        if not self.is_configured():
            return {"sent": False, "reason": "telegram_disabled_or_unconfigured"}

        severity = str(alert.get("severity", "informational")).lower()
        if not self._meets_severity(severity):
            return {"sent": False, "reason": "below_min_severity"}

        dedup_key = f"{alert.get('rule_id')}:{severity}"
        now = time.monotonic()
        last = self._last_sent_by_key.get(dedup_key, 0.0)
        if now - last < self.settings.telegram_cooldown_seconds:
            return {"sent": False, "reason": "deduplication_cooldown"}

        self.rate_limiter.check("telegram")
        self._last_sent_by_key[dedup_key] = now

        explanation = str(alert.get("explanation", ""))
        action = str(alert.get("recommended_action", ""))
        if not self.settings.telegram_include_sensitive:
            explanation = sanitize_text_for_ai(explanation, sanitize_private_ips=True)

        text = (
            f"[NetSentry Alert | {severity.upper()}]\n"
            f"Detection: {alert.get('detection_name')}\n"
            f"Confidence: {round(float(alert.get('confidence', 0)) * 100)}% | Risk: {alert.get('risk_score')}/100\n"
            f"Details: {explanation}\n"
            f"Recommended Action: {action}"
        )
        return await self._send_message(text)

    async def send_test_notification(self) -> dict[str, Any]:
        if not (self.settings.secrets.telegram_bot_token and self.settings.telegram_chat_id):
            return {"sent": False, "reason": "missing_bot_token_or_chat_id"}
        self.rate_limiter.check("telegram")
        return await self._send_message(
            "[NetSentry | 911's LAB] Test notification verified. Defensive monitoring alerts are operational."
        )

    async def _send_message(self, text: str) -> dict[str, Any]:
        url = f"https://api.telegram.org/bot{self.settings.secrets.telegram_bot_token}/sendMessage"
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(
                    url,
                    json={
                        "chat_id": self.settings.telegram_chat_id,
                        "text": text[:4000],
                        "disable_web_page_preview": True,
                    },
                )
                resp.raise_for_status()
            return {"sent": True}
        except Exception as exc:
            return {"sent": False, "reason": f"delivery_failed:{type(exc).__name__}"}
