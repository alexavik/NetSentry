"""Marshmallow request validation schemas for NetSentry REST API."""

from __future__ import annotations

from marshmallow import Schema, ValidationError as MarshmallowError, fields, validate

from backend.app.core.exceptions import ValidationError


class DiscoveryStartSchema(Schema):
    subnet_cidr = fields.String(required=False, allow_none=True, validate=validate.Length(max=64))
    interface_name = fields.String(required=False, allow_none=True, validate=validate.Length(max=64))


class MonitoringStartSchema(Schema):
    interface_name = fields.String(required=False, allow_none=True, validate=validate.Length(max=64))
    interval_seconds = fields.Integer(
        required=False, allow_none=True, validate=validate.Range(min=1, max=3600)
    )


class DeviceUpdateSchema(Schema):
    user_label = fields.String(required=False, allow_none=True, validate=validate.Length(max=128))
    classification = fields.String(
        required=False,
        validate=validate.OneOf(["unknown", "trusted", "gateway", "self", "infrastructure", "watch"]),
    )


class AlertResolveSchema(Schema):
    note = fields.String(required=False, allow_none=True, validate=validate.Length(max=2000))


class AlertNoteSchema(Schema):
    note = fields.String(required=True, validate=validate.Length(min=1, max=2000))
    author = fields.String(required=False, validate=validate.Length(min=1, max=64))


class AlertReadSchema(Schema):
    is_read = fields.Boolean(required=False, load_default=True)


class DetectionRuleUpdateSchema(Schema):
    id = fields.String(required=True, validate=validate.Length(min=1, max=64))
    enabled = fields.Boolean(required=False)
    threshold = fields.Float(required=False, validate=validate.Range(min=0.1, max=1000000.0))
    severity = fields.String(
        required=False,
        validate=validate.OneOf(["critical", "high", "medium", "low", "informational"]),
    )
    window_seconds = fields.Integer(
        required=False, validate=validate.Range(min=30, max=86400)
    )


class ProbeRunSchema(Schema):
    probe_type = fields.String(
        required=True, validate=validate.OneOf(["tcp", "dns", "ping"])
    )
    target = fields.String(required=True, validate=validate.Length(min=1, max=253))
    port = fields.Integer(required=False, load_default=443, validate=validate.Range(min=1, max=65535))
    resolver_ip = fields.String(required=False, allow_none=True, validate=validate.Length(max=64))


class AIAnalyzeSchema(Schema):
    task_type = fields.String(
        required=False,
        load_default="general_analysis",
        validate=validate.Length(min=1, max=64),
    )
    question = fields.String(required=True, validate=validate.Length(min=2, max=2000))
    context = fields.Dict(required=False, load_default=dict)
    user_confirmed_external = fields.Boolean(required=False, load_default=False)


class ReportExportSchema(Schema):
    format = fields.String(
        required=False, load_default="json", validate=validate.OneOf(["json", "csv", "html"])
    )
    include_traffic = fields.Boolean(required=False, load_default=True)
    include_health = fields.Boolean(required=False, load_default=True)
    include_devices = fields.Boolean(required=False, load_default=True)
    include_alerts = fields.Boolean(required=False, load_default=True)


def validate_payload(schema: Schema, data: dict) -> dict:
    try:
        return schema.load(data or {})
    except MarshmallowError as exc:
        raise ValidationError("Request validation failed.", details={"fields": exc.messages}) from exc
