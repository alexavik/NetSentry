"""Alert creation, deduplication, filtering, notes, and resolution."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
import uuid

from sqlalchemy import desc, or_, select
from sqlalchemy.orm import selectinload

from backend.app.database.engine import DatabaseManager
from backend.app.database.models import IncidentNote, SecurityAlert
from backend.app.detection.engine import DetectionFinding


def _serialize_alert(alert: SecurityAlert) -> dict[str, Any]:
    return {
        "id": alert.id,
        "rule_id": alert.rule_id,
        "detection_name": alert.detection_name,
        "severity": alert.severity,
        "risk_score": alert.risk_score,
        "confidence": alert.confidence,
        "status": alert.status,
        "is_read": alert.is_read,
        "evidence_source": alert.evidence_source,
        "metadata": alert.metadata_json,
        "explanation": alert.explanation,
        "recommended_action": alert.recommended_action,
        "occurrence_count": alert.occurrence_count,
        "timestamp": alert.timestamp.isoformat() if alert.timestamp else None,
        "last_seen": alert.last_seen.isoformat() if alert.last_seen else None,
        "resolved_at": alert.resolved_at.isoformat() if alert.resolved_at else None,
        "notes": [
            {
                "id": n.id,
                "author": n.author,
                "note": n.note,
                "created_at": n.created_at.isoformat() if n.created_at else None,
            }
            for n in getattr(alert, "notes", [])
        ],
    }


class AlertManager:
    """Manages alert lifecycle, deduplication, and incident investigation notes."""

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    async def ingest_findings(self, findings: list[DetectionFinding]) -> list[dict[str, Any]]:
        """Persist new findings or deduplicate into active open alerts."""
        created_or_updated: list[dict[str, Any]] = []
        now = datetime.now(timezone.utc)

        async with self.db.session() as db:
            for f in findings:
                existing = await db.scalar(
                    select(SecurityAlert)
                    .options(selectinload(SecurityAlert.notes))
                    .where(
                        SecurityAlert.dedup_key == f.dedup_key,
                        SecurityAlert.status != "resolved",
                    )
                    .order_by(desc(SecurityAlert.timestamp))
                )
                if existing:
                    existing.occurrence_count += 1
                    existing.last_seen = now
                    existing.metadata_json = f.metadata
                    existing.confidence = max(existing.confidence, f.confidence)
                    await db.flush()
                    created_or_updated.append({**_serialize_alert(existing), "is_new": False})
                else:
                    alert = SecurityAlert(
                        id=f"alt-{str(uuid.uuid4())[:10]}",
                        rule_id=f.rule_id,
                        detection_name=f.detection_name,
                        severity=f.severity,
                        risk_score=f.risk_score,
                        confidence=f.confidence,
                        status="open",
                        is_read=False,
                        evidence_source=f.evidence_source,
                        metadata_json=f.metadata,
                        explanation=f.explanation,
                        recommended_action=f.recommended_action,
                        dedup_key=f.dedup_key,
                        occurrence_count=1,
                        timestamp=now,
                        last_seen=now,
                    )
                    db.add(alert)
                    await db.flush()
                    created_or_updated.append({**_serialize_alert(alert), "is_new": True})
            await db.commit()
        return created_or_updated

    async def list_alerts(
        self,
        *,
        severity: str | None = None,
        status: str | None = None,
        search: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        async with self.db.session() as db:
            stmt = select(SecurityAlert).options(selectinload(SecurityAlert.notes))
            if severity:
                stmt = stmt.where(SecurityAlert.severity == severity.lower())
            if status:
                stmt = stmt.where(SecurityAlert.status == status.lower())
            if search:
                q = f"%{search.strip()}%"
                stmt = stmt.where(
                    or_(
                        SecurityAlert.detection_name.ilike(q),
                        SecurityAlert.explanation.ilike(q),
                        SecurityAlert.rule_id.ilike(q),
                    )
                )
            stmt = stmt.order_by(desc(SecurityAlert.last_seen)).limit(max(1, min(limit, 500)))
            rows = (await db.scalars(stmt)).all()
            return [_serialize_alert(r) for r in rows]

    async def get_alert(self, alert_id: str) -> dict[str, Any] | None:
        async with self.db.session() as db:
            row = await db.scalar(
                select(SecurityAlert)
                .options(selectinload(SecurityAlert.notes))
                .where(SecurityAlert.id == alert_id)
            )
            return _serialize_alert(row) if row else None

    async def mark_read(self, alert_id: str, is_read: bool = True) -> dict[str, Any] | None:
        async with self.db.session() as db:
            row = await db.scalar(
                select(SecurityAlert)
                .options(selectinload(SecurityAlert.notes))
                .where(SecurityAlert.id == alert_id)
            )
            if not row:
                return None
            row.is_read = is_read
            await db.commit()
            return _serialize_alert(row)

    async def resolve_alert(self, alert_id: str, note: str | None = None) -> dict[str, Any] | None:
        async with self.db.session() as db:
            row = await db.scalar(
                select(SecurityAlert)
                .options(selectinload(SecurityAlert.notes))
                .where(SecurityAlert.id == alert_id)
            )
            if not row:
                return None
            row.status = "resolved"
            row.is_read = True
            row.resolved_at = datetime.now(timezone.utc)
            if note and note.strip():
                db.add(IncidentNote(alert_id=alert_id, author="analyst", note=note.strip()))
            await db.commit()
            await db.refresh(row, ["notes"])
            return _serialize_alert(row)

    async def add_note(
        self, alert_id: str, note: str, author: str = "analyst"
    ) -> dict[str, Any] | None:
        async with self.db.session() as db:
            row = await db.scalar(
                select(SecurityAlert)
                .options(selectinload(SecurityAlert.notes))
                .where(SecurityAlert.id == alert_id)
            )
            if not row:
                return None
            db.add(IncidentNote(alert_id=alert_id, author=author, note=note.strip()))
            await db.commit()
            await db.refresh(row, ["notes"])
            return _serialize_alert(row)
