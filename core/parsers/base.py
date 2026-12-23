"""Base parser interface and safe timestamp parsing utilities."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Optional

from core.schema import EvidenceFile, NormalizedEvent, ParseError


def parse_syslog_timestamp(raw_ts: str, reference_year: Optional[int] = None) -> Optional[datetime]:
    """Parse RFC 3164 ('Dec 23 14:02:11') or ISO-8601 timestamps into UTC datetime."""
    ts = raw_ts.strip()
    if not ts:
        return None

    # ISO-8601 / RFC 5424 timestamps
    iso_candidate = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
    try:
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        pass

    # RFC 3164 traditional syslog format (e.g., "Dec 23 14:02:11" or "Dec  3 04:02:11")
    year = reference_year if reference_year is not None else datetime.now(timezone.utc).year
    collapsed = " ".join(ts.split())
    try:
        dt = datetime.strptime(f"{year} {collapsed}", "%Y %b %d %H:%M:%S")
        return dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def parse_apache_timestamp(raw_ts: str) -> Optional[datetime]:
    """Parse Apache CLF timestamp ('23/Dec/2026:14:02:11 +0000') into UTC datetime."""
    ts = raw_ts.strip()
    if not ts:
        return None
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S"):
        try:
            dt = datetime.strptime(ts, fmt)
            if dt.tzinfo is None:
                return dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            continue
    return None


class BaseParser(ABC):
    """Abstract base class for TraceBack log parsers."""

    source_name: str = "unknown"

    def __init__(self, reference_year: Optional[int] = None) -> None:
        self.reference_year = reference_year

    def parse_evidence(self, evidence: EvidenceFile) -> tuple[list[NormalizedEvent], list[ParseError]]:
        """Parse all lines in an EvidenceFile, preserving malformed lines as ParseError."""
        events: list[NormalizedEvent] = []
        errors: list[ParseError] = []

        for line_no, raw_line in enumerate(evidence.raw_lines, start=1):
            if not raw_line.strip():
                continue
            event, error_reason = self.parse_line(raw_line, evidence.evidence_id, line_no)
            if event is not None:
                events.append(event)
            else:
                errors.append(
                    ParseError(
                        evidence_id=evidence.evidence_id,
                        filename=evidence.filename,
                        line_number=line_no,
                        raw_line=raw_line,
                        reason=error_reason or "Unrecognized log format",
                        source_format=self.source_name,
                    )
                )

        return events, errors

    @abstractmethod
    def parse_line(
        self, raw_line: str, evidence_id: str, line_number: int
    ) -> tuple[Optional[NormalizedEvent], Optional[str]]:
        """Parse a single raw log line into a NormalizedEvent or return an error reason."""
