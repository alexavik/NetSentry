"""Detection rules evaluation, alert deduplication, investigation notes, and resolution."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from backend.app.database.models import MonitoringSession, NetworkEvent, TrafficMeasurement
from backend.app.main import build_services


@pytest.mark.asyncio
async def test_detection_rules_trigger_and_alert_lifecycle(test_settings):
    test_settings.blocked_destinations = ["blocked.evil.example"]
    svc = await build_services(test_settings)
    try:
        rules = await svc.detection.list_rules()
        assert len(rules) == 12

        now = datetime.now(timezone.utc)
        async with svc.db.session() as db:
            db.add(MonitoringSession(id="sess-test", interface_name="eth0", interval_seconds=5))
            await db.flush()
            # 6 failed connectivity probes -> repeated_failed_connections + repeated_source_failures
            for i in range(6):
                db.add(
                    NetworkEvent(
                        event_type="connectivity_probe",
                        severity="low",
                        source="test_probe",
                        target=f"10.0.0.99:{8000+i}",
                        success=False,
                        message="Connection refused",
                        timestamp=now,
                    )
                )
            # 4 DNS failures -> repeated_dns_failures
            for _ in range(4):
                db.add(
                    NetworkEvent(
                        event_type="dns_probe",
                        severity="medium",
                        source="test_dns",
                        target="xkq9z8m7v4p2n1q8r.example.com",
                        success=False,
                        message="DNS failed",
                        timestamp=now,
                    )
                )
            # Blocked destination hit + gateway change
            db.add(
                NetworkEvent(
                    event_type="dns_probe",
                    severity="medium",
                    source="test_dns",
                    target="blocked.evil.example",
                    success=True,
                    message="Resolved",
                    timestamp=now,
                )
            )
            db.add(
                NetworkEvent(
                    event_type="gateway_change",
                    severity="medium",
                    source="monitoring_engine",
                    target="10.0.0.254",
                    success=True,
                    metadata_json={"previous_gateway": "10.0.0.1", "new_gateway": "10.0.0.254"},
                    message="Gateway changed",
                    timestamp=now,
                )
            )
            # High active connections measurement
            db.add(
                TrafficMeasurement(
                    session_id="sess-test",
                    interface_name="eth0",
                    timestamp=now,
                    active_connections=150,
                    health_score=70.0,
                    measurement_mode="full_counters+probes",
                )
            )
            await db.commit()

        findings = await svc.detection.evaluate()
        rule_ids = {f.rule_id for f in findings}
        assert "repeated_failed_connections" in rule_ids
        assert "repeated_dns_failures" in rule_ids
        assert "blocked_destination_connection" in rule_ids
        assert "gateway_or_dns_config_change" in rule_ids
        assert "unusual_connection_bursts" in rule_ids
        assert "suspicious_dns_patterns" in rule_ids

        first_pass = await svc.alerts.ingest_findings(findings)
        assert len(first_pass) >= 5
        assert all(a["is_new"] for a in first_pass)

        # Second ingestion deduplicates into existing open alerts
        second_pass = await svc.alerts.ingest_findings(findings)
        assert all(not a["is_new"] for a in second_pass)
        assert second_pass[0]["occurrence_count"] == 2

        alert_id = first_pass[0]["id"]
        marked = await svc.alerts.mark_read(alert_id, True)
        assert marked["is_read"] is True

        noted = await svc.alerts.add_note(alert_id, "Verified test fixture.", author="tester")
        assert len(noted["notes"]) == 1

        resolved = await svc.alerts.resolve_alert(alert_id, note="Closed after verification.")
        assert resolved["status"] == "resolved"
        assert len(resolved["notes"]) == 2
    finally:
        await svc.db.close()
