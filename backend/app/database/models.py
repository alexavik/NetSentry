"""SQLAlchemy ORM models for NetSentry."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class SchemaVersion(Base):
    __tablename__ = "schema_versions"

    version: Mapped[int] = mapped_column(Integer, primary_key=True)
    description: Mapped[str] = mapped_column(String(255), nullable=False)
    applied_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class NetworkInterfaceRecord(Base):
    __tablename__ = "network_interfaces"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    status: Mapped[str] = mapped_column(String(32), default="unknown")
    ipv4_addresses: Mapped[list[str]] = mapped_column(JSON, default=list)
    ipv6_addresses: Mapped[list[str]] = mapped_column(JSON, default=list)
    mac_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mtu: Mapped[int | None] = mapped_column(Integer, nullable=True)
    subnet_cidr: Mapped[str | None] = mapped_column(String(64), nullable=True)
    is_loopback: Mapped[bool] = mapped_column(Boolean, default=False)
    stats_available: Mapped[bool] = mapped_column(Boolean, default=False)
    source: Mapped[str] = mapped_column(String(64), default="unknown")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class MonitoringSession(Base):
    __tablename__ = "monitoring_sessions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    interface_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    interval_seconds: Mapped[int] = mapped_column(Integer, default=5)
    status: Mapped[str] = mapped_column(String(32), default="running", index=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    samples_collected: Mapped[int] = mapped_column(Integer, default=0)
    measurement_source: Mapped[str] = mapped_column(String(128), default="platform_probes")
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)


class TrafficMeasurement(Base):
    __tablename__ = "traffic_measurements"
    __table_args__ = (
        Index("ix_traffic_session_ts", "session_id", "timestamp"),
        Index("ix_traffic_ts", "timestamp"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("monitoring_sessions.id", ondelete="CASCADE"), index=True
    )
    interface_name: Mapped[str] = mapped_column(String(64), default="all")
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    upload_bps: Mapped[float | None] = mapped_column(Float, nullable=True)
    download_bps: Mapped[float | None] = mapped_column(Float, nullable=True)
    total_bytes_sent: Mapped[int | None] = mapped_column(Integer, nullable=True)
    total_bytes_recv: Mapped[int | None] = mapped_column(Integer, nullable=True)
    active_connections: Mapped[int | None] = mapped_column(Integer, nullable=True)
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    packet_loss_pct: Mapped[float | None] = mapped_column(Float, nullable=True)
    dns_resolution_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    gateway_reachable: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    internet_reachable: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    health_score: Mapped[float] = mapped_column(Float, default=100.0)
    measurement_mode: Mapped[str] = mapped_column(String(64), default="probe_only")
    limitations: Mapped[str | None] = mapped_column(Text, nullable=True)


class DiscoveredDevice(Base):
    __tablename__ = "discovered_devices"
    __table_args__ = (Index("ix_device_ip_status", "ip_address", "status"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ip_address: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    mac_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    vendor: Mapped[str | None] = mapped_column(String(128), nullable=True)
    interface_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    subnet_cidr: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="online", index=True)
    classification: Mapped[str] = mapped_column(String(32), default="unknown")
    is_gateway: Mapped[bool] = mapped_column(Boolean, default=False)
    user_label: Mapped[str | None] = mapped_column(String(128), nullable=True)
    open_ports: Mapped[list[int]] = mapped_column(JSON, default=list)
    discovery_method: Mapped[str] = mapped_column(String(64), default="tcp_probe")
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class DeviceHistory(Base):
    __tablename__ = "device_history"
    __table_args__ = (Index("ix_dev_hist_ip_ts", "ip_address", "timestamp"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("discovered_devices.id", ondelete="SET NULL"), nullable=True
    )
    ip_address: Mapped[str] = mapped_column(String(64), index=True)
    event_type: Mapped[str] = mapped_column(String(64))  # discovered, online, offline, updated
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class NetworkEvent(Base):
    __tablename__ = "network_events"
    __table_args__ = (Index("ix_net_event_type_ts", "event_type", "timestamp"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_type: Mapped[str] = mapped_column(String(64), index=True)
    severity: Mapped[str] = mapped_column(String(24), default="informational")
    source: Mapped[str] = mapped_column(String(64), default="monitor")
    target: Mapped[str | None] = mapped_column(String(255), nullable=True)
    success: Mapped[bool] = mapped_column(Boolean, default=True)
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    message: Mapped[str] = mapped_column(Text, default="")
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str] = mapped_column(String(64), default="anomaly")
    severity: Mapped[str] = mapped_column(String(24), default="medium")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    threshold: Mapped[float] = mapped_column(Float, default=5.0)
    window_seconds: Mapped[int] = mapped_column(Integer, default=300)
    recommended_action: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class SecurityAlert(Base):
    __tablename__ = "security_alerts"
    __table_args__ = (
        Index("ix_alert_sev_status", "severity", "status"),
        Index("ix_alert_ts", "timestamp"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    rule_id: Mapped[str] = mapped_column(String(64), index=True)
    detection_name: Mapped[str] = mapped_column(String(128), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), index=True)  # critical, high, medium, low, informational
    risk_score: Mapped[int] = mapped_column(Integer, default=50)
    confidence: Mapped[float] = mapped_column(Float, default=0.7)
    status: Mapped[str] = mapped_column(String(32), default="open", index=True)  # open, acknowledged, resolved
    is_read: Mapped[bool] = mapped_column(Boolean, default=False)
    evidence_source: Mapped[str] = mapped_column(String(64), default="detection_engine")
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_action: Mapped[str] = mapped_column(Text, nullable=False)
    dedup_key: Mapped[str] = mapped_column(String(128), index=True)
    occurrence_count: Mapped[int] = mapped_column(Integer, default=1)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    notes: Mapped[list["IncidentNote"]] = relationship(
        back_populates="alert", cascade="all, delete-orphan"
    )


class IncidentNote(Base):
    __tablename__ = "incident_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("security_alerts.id", ondelete="CASCADE"), index=True
    )
    author: Mapped[str] = mapped_column(String(64), default="analyst")
    note: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    alert: Mapped["SecurityAlert"] = relationship(back_populates="notes")


class ThreatIntelResult(Base):
    __tablename__ = "threat_intel_results"
    __table_args__ = (Index("ix_intel_indicator_provider", "indicator", "provider"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    indicator: Mapped[str] = mapped_column(String(255), index=True)
    indicator_type: Mapped[str] = mapped_column(String(16))  # ip, domain
    provider: Mapped[str] = mapped_column(String(64), index=True)
    status: Mapped[str] = mapped_column(String(32), default="ok")  # ok, unavailable, local_only, skipped_private
    reputation_label: Mapped[str] = mapped_column(String(32), default="unknown")
    risk_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    summary: Mapped[str] = mapped_column(Text, default="")
    raw_metadata: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    queried_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AIAnalysisHistory(Base):
    __tablename__ = "ai_analysis_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    task_type: Mapped[str] = mapped_column(String(64), index=True)
    provider_endpoint: Mapped[str] = mapped_column(String(255))
    model_name: Mapped[str] = mapped_column(String(128))
    sanitized_prompt: Mapped[str] = mapped_column(Text, nullable=False)
    response_text: Mapped[str] = mapped_column(Text, nullable=False)
    advisory_only: Mapped[bool] = mapped_column(Boolean, default=True)
    status: Mapped[str] = mapped_column(String(32), default="completed")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class UserSettingRecord(Base):
    __tablename__ = "user_settings"

    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    value_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class ProviderMetadata(Base):
    __tablename__ = "provider_metadata"

    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    category: Mapped[str] = mapped_column(String(32))  # ai, threat_intel, notification
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    key_configured: Mapped[bool] = mapped_column(Boolean, default=False)
    key_hint: Mapped[str] = mapped_column(String(32), default="")
    endpoint: Mapped[str | None] = mapped_column(String(255), nullable=True)
    extra_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
