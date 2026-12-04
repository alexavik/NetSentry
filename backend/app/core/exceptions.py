"""Structured domain exceptions for NetSentry."""

from __future__ import annotations


class NetSentryError(Exception):
    """Base exception for NetSentry."""

    status_code: int = 500
    error_code: str = "internal_error"

    def __init__(self, message: str, *, details: dict | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}


class ValidationError(NetSentryError):
    status_code = 400
    error_code = "validation_error"


class SecurityScopeError(NetSentryError):
    status_code = 403
    error_code = "security_scope_error"


class UnauthorizedError(NetSentryError):
    status_code = 401
    error_code = "unauthorized"


class NotFoundError(NetSentryError):
    status_code = 404
    error_code = "not_found"


class RateLimitError(NetSentryError):
    status_code = 429
    error_code = "rate_limited"


class ExternalProviderError(NetSentryError):
    status_code = 502
    error_code = "external_provider_error"
