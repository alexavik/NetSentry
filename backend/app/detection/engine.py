"""Deterministic defensive detection engine evaluating real telemetry."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import math
from typing import Any

from sqlalchemy import select

from backend.app.config.settings import AppSettings
from backend.app.database.engine import DatabaseManager
from backend.app.database.models import DetectionRule, NetworkEvent, TrafficMeasurement
from backend.app.detection.rules import DEFAULT_DETECTION_RULES


@dataclass
class DetectionFinding:
    rule_id: str
    detection_name: str
    severity: str
    risk_score: int
    confidence: float
    evidence_source: str
    metadata: dict[str, Any]
    explanation: str
    recommended_action: str
    dedup_key: str


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy of a domain label for explainable DNS anomaly scoring."""
    cleaned = "".join(ch for ch in text.lower() if ch.isalnum())
    if not cleaned:
        return 0.0
    counts = Counter(cleaned)
    length = len(cleaned)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


class DetectionEngine:
    """Evaluates all 12 configurable detection rules against database telemetry."""

    def __init__(self, settings: AppSettings, db: DatabaseManager) -> None:
        self.settings = settings
        self.db = db

    async def ensure_default_rules(self) -> None:
        async with self.db.session() as db:
            existing_ids = set((await db.scalars(select(DetectionRule.id))).all())
            for rule in DEFAULT_DETECTION_RULES:
                if rule.id not in existing_ids:
                    db.add(
                        DetectionRule(
                            id=rule.id,
                            name=rule.name,
                            description=rule.description,
                            category=rule.category,
                            severity=rule.severity,
                            enabled=True,
                            threshold=rule.threshold,
                            window_seconds=rule.window_seconds,
                            recommended_action=rule.recommended_action,
                        )
                    )
            await db.commit()

    async def list_rules(self) -> list[dict[str, Any]]:
        await self.ensure_default_rules()
        async with self.db.session() as db:
            rows = (await db.scalars(select(DetectionRule).order_by(DetectionRule.id))).all()
            return [
                {
                    "id": r.id,
                    "name": r.name,
                    "description": r.description,
                    "category": r.category,
                    "severity": r.severity,
                    "enabled": r.enabled,
                    "threshold": r.threshold,
                    "window_seconds": r.window_seconds,
                    "recommended_action": r.recommended_action,
                    "updated_at": r.updated_at.isoformat() if r.updated_at else None,
                }
                for r in rows
            ]

    async def update_rule(
        self,
        rule_id: str,
        *,
        enabled: bool | None = None,
        threshold: float | None = None,
        severity: str | None = None,
        window_seconds: int | None = None,
    ) -> dict[str, Any] | None:
        await self.ensure_default_rules()
        async with self.db.session() as db:
            rule = await db.scalar(select(DetectionRule).where(DetectionRule.id == rule_id))
            if not rule:
                return None
            if enabled is not None:
                rule.enabled = enabled
            if threshold is not None:
                rule.threshold = float(threshold)
            if severity is not None:
                rule.severity = severity
            if window_seconds is not None:
                rule.window_seconds = max(30, int(window_seconds))
            await db.commit()
            return {
                "id": rule.id,
                "name": rule.name,
                "description": rule.description,
                "category": rule.category,
                "severity": rule.severity,
                "enabled": rule.enabled,
                "threshold": rule.threshold,
                "window_seconds": rule.window_seconds,
                "recommended_action": rule.recommended_action,
                "updated_at": rule.updated_at.isoformat() if rule.updated_at else None,
            }

    async def evaluate(self) -> list[DetectionFinding]:
        """Run all enabled rules against recent measurements and events."""
        await self.ensure_default_rules()
        now = datetime.now(timezone.utc)
        findings: list[DetectionFinding] = []

        async with self.db.session() as db:
            rules = {
                r.id: r
                for r in (await db.scalars(select(DetectionRule))).all()
                if r.enabled
            }
            max_window = max((r.window_seconds for r in rules.values()), default=600)
            cutoff = now - timedelta(seconds=max_window)

            events = (
                await db.scalars(
                    select(NetworkEvent)
                    .where(NetworkEvent.timestamp >= cutoff)
                    .order_by(NetworkEvent.timestamp.desc())
                )
            ).all()
            measurements = (
                await db.scalars(
                    select(TrafficMeasurement)
                    .where(TrafficMeasurement.timestamp >= cutoff)
                    .order_by(TrafficMeasurement.timestamp.desc())
                )
            ).all()

        def _within(evt_ts: datetime, window_sec: int) -> bool:
            ts = evt_ts if evt_ts.tzinfo else evt_ts.replace(tzinfo=timezone.utc)
            return ts >= now - timedelta(seconds=window_sec)

        # 1. Repeated failed connection attempts
        if r := rules.get("repeated_failed_connections"):
            failed_conns = [
                e
                for e in events
                if e.event_type in {"connectivity_probe", "tcp_probe", "connection_attempt"}
                and not e.success
                and _within(e.timestamp, r.window_seconds)
            ]
            if len(failed_conns) >= r.threshold:
                findings.append(
                    DetectionFinding(
                        rule_id=r.id,
                        detection_name=r.name,
                        severity=r.severity,
                        risk_score=55,
                        confidence=min(0.95, 0.55 + 0.05 * len(failed_conns)),
                        evidence_source="network_events",
                        metadata={
                            "failed_count": len(failed_conns),
                            "targets": list({e.target for e in failed_conns if e.target})[:10],
                        },
                        explanation=f"Observed {len(failed_conns)} failed connection probes within {r.window_seconds}s (threshold {int(r.threshold)}).",
                        recommended_action=r.recommended_action,
                        dedup_key=f"{r.id}",
                    )
                )

        # 2. Unusual connection bursts
        if r := rules.get("unusual_connection_bursts"):
            high_conns = [
                m
                for m in measurements
                if m.active_connections is not None
                and m.active_connections >= r.threshold
                and _within(m.timestamp, r.window_seconds)
            ]
            if high_conns:
                peak = max(m.active_connections or 0 for m in high_conns)
                findings.append(
                    DetectionFinding(
                        rule_id=r.id,
                        detection_name=r.name,
                        severity=r.severity,
                        risk_score=70,
                        confidence=0.78,
                        evidence_source="traffic_measurements",
                        metadata={"peak_active_connections": peak, "threshold": r.threshold},
                        explanation=f"Active socket count peaked at {peak}, exceeding burst threshold ({int(r.threshold)}).",
                        recommended_action=r.recommended_action,
                        dedup_key=f"{r.id}",
                    )
                )

        # 3. Unexpected device inventory change
        if r := rules.get("unexpected_inventory_change"):
            inv_events = [
                e
                for e in events
                if e.event_type == "inventory_change" and _within(e.timestamp, r.window_seconds)
            ]
            new_devs: list[str] = []
            for e in inv_events:
                new_devs.extend(e.metadata_json.get("new_devices", []))
            if len(new_devs) >= r.threshold:
                findings.append(
                    DetectionFinding(
                        rule_id=r.id,
                        detection_name=r.name,
                        severity=r.severity,
                        risk_score=30,
                        confidence=0.85,
                        evidence_source="discovery_scanner",
                        metadata={"new_devices": list(dict.fromkeys(new_devs))},
                        explanation=f"Detected {len(set(new_devs))} newly observed device(s) on local subnet. Unknown devices are not assumed malicious.",
                        recommended_action=r.recommended_action,
                        dedup_key=f"{r.id}:{'-'.join(sorted(set(new_devs))[:5])}",
                    )
                )

        # 4. Repeated DNS resolution failures
        if r := rules.get("repeated_dns_failures"):
            dns_fails = [
                e
                for e in events
                if e.event_type == "dns_probe"
                and not e.success
                and _within(e.timestamp, r.window_seconds)
            ]
            if len(dns_fails) >= r.threshold:
                findings.append(
                    DetectionFinding(
                        rule_id=r.id,
                        detection_name=r.name,
                        severity=r.severity,
                        risk_score=60,
                        confidence=min(0.95, 0.6 + 0.06 * len(dns_fails)),
                        evidence_source="dns_probes",
                        metadata={
                            "failure_count": len(dns_fails),
                            "domains": list({e.target for e in dns_fails if e.target})[:10],
                        },
                        explanation=f"Recorded {len(dns_fails)} DNS lookup failures in the last {r.window_seconds}s.",
                        recommended_action=r.recommended_action,
                        dedup_key=f"{r.id}",
                    )
                )

        # 5. Connections to user-defined blocked destinations
        if (r := rules.get("blocked_destination_connection")) and self.settings.blocked_destinations:
            blocked_set = {b.lower() for b in self.settings.blocked_destinations}
            hits = [
                e
                for e in events
                if e.target
                and any(b in e.target.lower() for b in blocked_set)
                and _within(e.timestamp, r.window_seconds)
            ]
            if len(hits) >= r.threshold:
                findings.append(
                    DetectionFinding(
                        rule_id=r.id,
                        detection_name=r.name,
                        severity=r.severity,
                        risk_score=85,
                        confidence=0.95,
                        evidence_source="policy_blocklist",
                        metadata={"matched_targets": list({e.target for e in hits if e.target})},
                        explanation=f"Telemetry observed {len(hits)} event(s) targeting user-defined blocked destination(s).",
                        recommended_action=r.recommended_action,
                        dedup_key=f"{r.id}:{'-'.join(sorted({e.target or '' for e in hits}))}",
                    )
                )

        # 6. Unusual outbound connection patterns (latency spike)
        if r := rules.get("unusual_outbound_patterns"):
            lat_spikes = [
                m
                for m in measurements
                if m.latency_ms is not None
                and m.latency_ms >= r.threshold
                and _within(m.timestamp, r.window_seconds)
            ]
            if len(lat_spikes) >= 2:
                max_lat = max(m.latency_ms or 0.0 for m in lat_spikes)
                findings.append(
                    DetectionFinding(
                        rule_id=r.id,
                        detection_name=r.name,
                        severity=r.severity,
                        risk_score=50,
                        confidence=0.72,
                        evidence_source="latency_probes",
                        metadata={"spike_count": len(lat_spikes), "peak_latency_ms": max_lat},
                        explanation=f"Observed {len(lat_spikes)} outbound latency spikes (peak {max_lat:.1f} ms >= {r.threshold} ms).",
                        recommended_action=r.recommended_action,
                        dedup_key=f"{r.id}",
                    )
                )

        # 7. Repeated connections to unavailable ports
        if r := rules.get("repeated_unavailable_ports"):
            port_refused = [
                e
                for e in events
                if not e.success
                and "refused" in (e.message or "").lower()
                and _within(e.timestamp, r.window_seconds)
            ]
            if len(port_refused) >= r.threshold:
                findings.append(
                    DetectionFinding(
                        rule_id=r.id,
                        detection_name=r.name,
                        severity=r.severity,
                        risk_score=58,
                        confidence=0.76,
                        evidence_source="tcp_probes",
                        metadata={"refused_count": len(port_refused)},
                        explanation=f"Recorded {len(port_refused)} connection-refused events against unavailable ports.",
                        recommended_action=r.recommended_action,
                        dedup_key=f"{r.id}",
                    )
                )

        # 8. Unexpected gateway or DNS config change
        if r := rules.get("gateway_or_dns_config_change"):
            cfg_changes = [
                e
                for e in events
                if e.event_type in {"gateway_change", "dns_config_change"}
                and _within(e.timestamp, r.window_seconds)
            ]
            if len(cfg_changes) >= r.threshold:
                latest = cfg_changes[0]
                findings.append(
                    DetectionFinding(
                        rule_id=r.id,
                        detection_name=r.name,
                        severity=r.severity,
                        risk_score=75,
                        confidence=0.88,
                        evidence_source="platform_config_monitor",
                        metadata=latest.metadata_json,
                        explanation=latest.message,
                        recommended_action=r.recommended_action,
                        dedup_key=f"{r.id}:{latest.event_type}:{latest.target}",
                    )
                )

        # 9. Abnormal traffic spike vs baseline
        if r := rules.get("abnormal_traffic_spike"):
            bw_samples = [
                (m.upload_bps or 0.0) + (m.download_bps or 0.0)
                for m in measurements
                if m.upload_bps is not None and m.download_bps is not None
            ]
            if len(bw_samples) >= 5:
                latest_bw = bw_samples[0]
                baseline = sum(bw_samples[1:]) / len(bw_samples[1:])
                if baseline > 1024 and latest_bw >= baseline * r.threshold:
                    findings.append(
                        DetectionFinding(
                            rule_id=r.id,
                            detection_name=r.name,
                            severity=r.severity,
                            risk_score=62,
                            confidence=0.74,
                            evidence_source="traffic_counters",
                            metadata={
                                "latest_total_bps": round(latest_bw, 1),
                                "baseline_bps": round(baseline, 1),
                                "multiplier": round(latest_bw / baseline, 2),
                            },
                            explanation=f"Traffic throughput ({latest_bw:.0f} bps) spiked {latest_bw/baseline:.1f}x above rolling baseline ({baseline:.0f} bps).",
                            recommended_action=r.recommended_action,
                            dedup_key=f"{r.id}",
                        )
                    )

        # 10. Repeated connection failures from same source
        if r := rules.get("repeated_source_failures"):
            src_counts = Counter(
                e.source for e in events if not e.success and _within(e.timestamp, r.window_seconds)
            )
            for src, cnt in src_counts.items():
                if cnt >= r.threshold:
                    findings.append(
                        DetectionFinding(
                            rule_id=r.id,
                            detection_name=r.name,
                            severity=r.severity,
                            risk_score=55,
                            confidence=0.75,
                            evidence_source="network_events",
                            metadata={"source": src, "failure_count": cnt},
                            explanation=f"Source '{src}' logged {cnt} failed network events within {r.window_seconds}s.",
                            recommended_action=r.recommended_action,
                            dedup_key=f"{r.id}:{src}",
                        )
                    )

        # 11. Suspicious DNS patterns (explainable entropy / long label check)
        if r := rules.get("suspicious_dns_patterns"):
            dns_events = [
                e for e in events if e.event_type == "dns_probe" and e.target and _within(e.timestamp, r.window_seconds)
            ]
            suspicious_domains: list[dict[str, Any]] = []
            for e in dns_events:
                label = e.target.split(".")[0]
                ent = shannon_entropy(label)
                if (ent >= r.threshold and len(label) >= 12) or len(label) >= 32:
                    suspicious_domains.append({"domain": e.target, "entropy": round(ent, 2), "length": len(label)})
            if suspicious_domains:
                findings.append(
                    DetectionFinding(
                        rule_id=r.id,
                        detection_name=r.name,
                        severity=r.severity,
                        risk_score=72,
                        confidence=0.7,
                        evidence_source="dns_analyzer",
                        metadata={"domains": suspicious_domains[:10]},
                        explanation=f"Detected {len(suspicious_domains)} queried domain(s) with high label entropy (>= {r.threshold}) or abnormal label length.",
                        recommended_action=r.recommended_action,
                        dedup_key=f"{r.id}:{suspicious_domains[0]['domain']}",
                    )
                )

        # 12. Unusual connection frequency
        if r := rules.get("unusual_connection_frequency"):
            recent_conns = [
                e
                for e in events
                if e.event_type in {"connectivity_probe", "tcp_probe", "connection_attempt"}
                and _within(e.timestamp, r.window_seconds)
            ]
            if len(recent_conns) >= r.threshold:
                findings.append(
                    DetectionFinding(
                        rule_id=r.id,
                        detection_name=r.name,
                        severity=r.severity,
                        risk_score=45,
                        confidence=0.68,
                        evidence_source="network_events",
                        metadata={"event_count": len(recent_conns), "window_seconds": r.window_seconds},
                        explanation=f"Recorded {len(recent_conns)} connection events in {r.window_seconds}s, exceeding cadence threshold ({int(r.threshold)}).",
                        recommended_action=r.recommended_action,
                        dedup_key=f"{r.id}",
                    )
                )

        return findings
