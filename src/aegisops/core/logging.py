"""Structured JSON logging with correlation/trace context and secret redaction."""

from __future__ import annotations

from contextvars import ContextVar
from datetime import datetime, timezone
import json
import logging
import re
from typing import Any

trace_id_var: ContextVar[str] = ContextVar("trace_id", default="-")
incident_id_var: ContextVar[str | None] = ContextVar("incident_id", default=None)

_REDACTION_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._-]+", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"(postgresql(?:\+asyncpg)?://[^:]+:)[^@]+(@)", re.IGNORECASE), r"\1[REDACTED]\2"),
    (re.compile(r"\b(sk-[A-Za-z0-9_-]{10,}|gsk_[A-Za-z0-9_-]{10,}|AIza[A-Za-z0-9_-]{10,})\b"), "[REDACTED_KEY]"),
]


def redact_sensitive_text(text: str) -> str:
    """Scrub credentials, Bearer JWTs, DSN passwords, and provider keys from logs."""
    result = text
    for pattern, replacement in _REDACTION_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


class JsonLogFormatter(logging.Formatter):
    """Emit structured single-line JSON logs for container and SRE observability."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%S.%fZ"
            ),
            "level": record.levelname,
            "logger": record.name,
            "trace_id": trace_id_var.get(),
            "message": redact_sensitive_text(record.getMessage()),
        }
        inc_id = incident_id_var.get()
        if inc_id:
            payload["incident_id"] = inc_id
        for field in ("event", "status_code", "method", "path", "duration_ms", "code"):
            if hasattr(record, field):
                payload[field] = getattr(record, field)
        if record.exc_info:
            payload["exception"] = redact_sensitive_text(
                self.formatException(record.exc_info)
            )
        return json.dumps(payload, default=str)


def configure_logging(level: str = "INFO") -> None:
    """Configure root logger to emit structured JSON without duplicate handlers."""
    root = logging.getLogger()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    handler = logging.StreamHandler()
    handler.setFormatter(JsonLogFormatter())
    root.handlers = [handler]
