"""Safe structured logging with automatic secret redaction."""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
import re

SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]{8,}", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"\b(sk-[A-Za-z0-9_\-]{10,})\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(or-[A-Za-z0-9_\-]{10,})\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(\d{6,12}:[A-Za-z0-9_\-]{20,})\b"), "[REDACTED_BOT_TOKEN]"),
    (
        re.compile(
            r'(["\']?(?:api_?key|token|secret|password|authorization|x-api-key|x-apikey)["\']?\s*[:=]\s*["\']?)([^"\'\s,}]{6,})',
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
]


def redact_secrets(text: str) -> str:
    """Redact API keys, tokens, and credentials from log/output strings."""
    if not text:
        return text
    result = text
    for pattern, replacement in SECRET_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


class RedactingFilter(logging.Filter):
    """Logging filter that scrubs sensitive credentials from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_secrets(record.msg)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    redact_secrets(a) if isinstance(a, str) else a for a in record.args
                )
            elif isinstance(record.args, dict):
                record.args = {
                    k: redact_secrets(v) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
        return True


def configure_logging(log_dir: Path, level: int = logging.INFO) -> logging.Logger:
    """Configure NetSentry logger with rotating file handler and redaction."""
    log_dir.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("netsentry")
    logger.setLevel(level)
    logger.propagate = False

    if logger.handlers:
        return logger

    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )
    redactor = RedactingFilter()

    file_handler = RotatingFileHandler(
        log_dir / "netsentry.log",
        maxBytes=2 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8",
    )
    file_handler.setFormatter(formatter)
    file_handler.addFilter(redactor)
    logger.addHandler(file_handler)

    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    stream_handler.addFilter(redactor)
    logger.addHandler(stream_handler)

    return logger
