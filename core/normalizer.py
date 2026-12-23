"""Event normalization and untrusted content sanitization utilities."""

from __future__ import annotations

import html
import ipaddress
import re
from datetime import datetime, timezone
from typing import Iterable, Optional

from core.schema import NormalizedEvent, SEVERITY_ORDER

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def sanitize_display_text(value: Optional[str]) -> str:
    """Escape untrusted log text so it cannot be interpreted as HTML or control sequences."""
    if value is None:
        return ""
    cleaned = _CONTROL_CHARS_RE.sub("", str(value))
    return html.escape(cleaned, quote=True)


def sanitize_filename(filename: str) -> str:
    """Strip path traversal characters while keeping the visible basename."""
    base = filename.replace("\\", "/").split("/")[-1].strip()
    safe = re.sub(r"[^A-Za-z0-9._\- ]+", "_", base)
    return safe or "unnamed_evidence.log"


def validate_ip(candidate: Optional[str]) -> Optional[str]:
    """Return normalized IP string if valid IPv4/IPv6, else None (never fabricate IPs)."""
    if not candidate:
        return None
    stripped = candidate.strip()
    if stripped in {"-", "unknown", "localhost"}:
        return None
    try:
        return str(ipaddress.ip_address(stripped))
    except ValueError:
        return None


def normalize_username(candidate: Optional[str]) -> Optional[str]:
    """Normalize username without inventing values for missing fields."""
    if candidate is None:
        return None
    cleaned = candidate.strip().strip("'\"")
    if not cleaned or cleaned in {"-", "(unknown)", "unknown"}:
        return None
    return cleaned


def ensure_utc_datetime(dt: datetime) -> datetime:
    """Ensure every event timestamp is timezone-aware UTC for safe sorting and comparison."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def normalize_severity(severity: Optional[str]) -> str:
    """Normalize severity strings to one of info, low, medium, high, critical."""
    if not severity:
        return "info"
    lowered = severity.strip().lower()
    if lowered in SEVERITY_ORDER:
        return lowered
    return "info"


class EventNormalizer:
    """Validates, orders, and assigns deterministic IDs to parsed NormalizedEvent objects."""

    def normalize_batch(self, events: Iterable[NormalizedEvent]) -> list[NormalizedEvent]:
        """Normalize timestamps, IPs, usernames, severities, and sort chronologically."""
        normalized: list[NormalizedEvent] = []
        for event in events:
            normalized.append(
                NormalizedEvent(
                    timestamp=ensure_utc_datetime(event.timestamp),
                    source=event.source.strip(),
                    event_type=event.event_type.strip(),
                    source_ip=validate_ip(event.source_ip),
                    destination_ip=validate_ip(event.destination_ip),
                    username=normalize_username(event.username),
                    action=event.action.strip() or "unknown_action",
                    status=event.status.strip() or "unknown",
                    severity=normalize_severity(event.severity),
                    raw_log=event.raw_log,
                    evidence_id=event.evidence_id,
                    event_id="",
                    line_number=event.line_number,
                    process=event.process.strip() if event.process else None,
                    hostname=event.hostname.strip() if event.hostname else None,
                    details=dict(event.details) if event.details else {},
                )
            )

        normalized.sort(key=lambda e: (e.timestamp, e.evidence_id, e.line_number))
        for idx, event in enumerate(normalized, start=1):
            event.event_id = f"EVT-{idx:05d}"

        return normalized
