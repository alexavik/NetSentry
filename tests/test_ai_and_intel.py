"""Threat intelligence privacy/cache tests, AI fallback/mock tests, and Telegram tests."""

from __future__ import annotations

import pytest

from backend.app.main import build_services


@pytest.mark.asyncio
async def test_threat_intel_private_ip_and_unavailable_not_clean(test_settings):
    svc = await build_services(test_settings)
    try:
        # Private IP is never sent externally
        priv = await svc.intel.lookup_ip("192.168.1.50", allow_external=True)
        assert priv["is_private"] is True
        external_results = [r for r in priv["results"] if r["provider"] != "dns_local"]
        assert all(r["status"] == "skipped_private" for r in external_results)
        assert all(r["reputation_label"] == "unknown" for r in external_results)

        # Public IP in local-only mode skips external
        pub_local = await svc.intel.lookup_ip("8.8.8.8", allow_external=False)
        ext_local = [r for r in pub_local["results"] if r["provider"] != "dns_local"]
        assert all(r["status"] == "local_only" for r in ext_local)

        # Public IP with allow_external=True but missing API keys returns unavailable != clean
        pub_ext = await svc.intel.lookup_ip("8.8.8.8", allow_external=True)
        ext_unavail = [r for r in pub_ext["results"] if r["provider"] != "dns_local"]
        assert all(r["status"] == "unavailable" for r in ext_unavail)
        assert all(r["reputation_label"] == "unknown" for r in ext_unavail)
    finally:
        await svc.db.close()


@pytest.mark.asyncio
async def test_ai_assistant_privacy_confirmation_and_mocked_provider(test_settings, monkeypatch):
    svc = await build_services(test_settings)
    try:
        # Disabled AI falls back cleanly
        res_disabled = await svc.ai.analyze(
            task_type="session_summary",
            question="Summarize 192.168.1.10 status",
            context={"alerts": []},
        )
        assert res_disabled["status"] == "local_fallback_disabled"
        assert res_disabled["advisory_only"] is True
        assert "192.168.1.10" not in res_disabled["sanitized_prompt"]

        # Enabled AI without confirmation awaits privacy consent
        svc.settings.ai_enabled = True
        svc.settings.secrets.ai_api_key = "sk-test-valid-key-12345"
        res_unconfirmed = await svc.ai.analyze(
            task_type="anomaly_explanation",
            question="Why did DNS fail?",
            user_confirmed_external=False,
        )
        assert res_unconfirmed["status"] == "awaiting_privacy_confirmation"

        # Confirmed AI invokes OpenAI-compatible client cleanly (mocked)
        async def _mock_call(prompt_payload: str):
            assert "[PRIVATE_IP_1]" in prompt_payload
            return ("Advisory: DNS timeout detected; verify resolver reachability.", "completed")

        monkeypatch.setattr(svc.ai, "_call_openai_compatible", _mock_call)
        res_ok = await svc.ai.analyze(
            task_type="dns_troubleshooting",
            question="Check host 10.0.0.5 DNS timeouts",
            user_confirmed_external=True,
        )
        assert res_ok["status"] == "completed"
        assert "Advisory:" in res_ok["analysis"]
    finally:
        await svc.db.close()


@pytest.mark.asyncio
async def test_telegram_filtering_and_dedup(test_settings, monkeypatch):
    test_settings.telegram_enabled = True
    test_settings.telegram_chat_id = "123456"
    test_settings.telegram_min_severity = "high"
    test_settings.secrets.telegram_bot_token = "123456:TESTTOKENABCDEF1234567890"

    svc = await build_services(test_settings)
    try:
        low_res = await svc.telegram.notify_alert(
            {"rule_id": "r1", "severity": "low", "detection_name": "Low Test"}
        )
        assert low_res["sent"] is False
        assert low_res["reason"] == "below_min_severity"

        sent_texts: list[str] = []

        async def _mock_send(text: str):
            sent_texts.append(text)
            return {"sent": True}

        monkeypatch.setattr(svc.telegram, "_send_message", _mock_send)
        high_alert = {
            "rule_id": "r2",
            "severity": "high",
            "detection_name": "Blocked Destination",
            "confidence": 0.9,
            "risk_score": 85,
            "explanation": "Traffic from 10.1.2.3 observed",
            "recommended_action": "Inspect host",
        }
        first = await svc.telegram.notify_alert(high_alert)
        assert first["sent"] is True
        # Private IP should be scrubbed when include_sensitive=False
        assert "10.1.2.3" not in sent_texts[0]

        # Second immediate identical alert is deduplicated by cooldown
        second = await svc.telegram.notify_alert(high_alert)
        assert second["sent"] is False
        assert second["reason"] == "deduplication_cooldown"
    finally:
        await svc.db.close()
