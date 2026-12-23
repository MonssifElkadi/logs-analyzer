"""Core data schemas for TraceBack DFIR platform."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Optional


SEVERITY_ORDER: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def max_severity(severities: list[str] | tuple[str, ...]) -> str:
    """Return the highest severity label from an iterable of severity strings."""
    if not severities:
        return "info"
    return max(severities, key=lambda s: SEVERITY_ORDER.get(s.lower(), 0)).lower()


@dataclass(frozen=True)
class EvidenceFile:
    """Immutable metadata and preserved original content for an uploaded log file."""

    evidence_id: str
    filename: str
    original_filename: str
    sha256: str
    size_bytes: int
    detected_format: str
    ingested_at: datetime
    raw_content: str
    raw_lines: tuple[str, ...]
    line_count: int
    encoding_warnings: bool = False

    def to_metadata_dict(self) -> dict[str, Any]:
        """Return metadata dictionary without duplicating full raw content."""
        return {
            "evidence_id": self.evidence_id,
            "filename": self.filename,
            "original_filename": self.original_filename,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "detected_format": self.detected_format,
            "ingested_at": self.ingested_at.isoformat(),
            "line_count": self.line_count,
            "encoding_warnings": self.encoding_warnings,
        }


@dataclass(frozen=True)
class ParseError:
    """Represents a malformed or unparseable log line preserved for manual review."""

    evidence_id: str
    filename: str
    line_number: int
    raw_line: str
    reason: str
    source_format: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class NormalizedEvent:
    """Common normalized forensic event across all supported log sources."""

    timestamp: datetime
    source: str
    event_type: str
    source_ip: Optional[str]
    destination_ip: Optional[str]
    username: Optional[str]
    action: str
    status: str
    severity: str
    raw_log: str
    evidence_id: str
    event_id: str = ""
    line_number: int = 0
    process: Optional[str] = None
    hostname: Optional[str] = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize normalized event to a JSON/CSV-friendly dictionary."""
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp.isoformat(),
            "source": self.source,
            "event_type": self.event_type,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "username": self.username,
            "action": self.action,
            "status": self.status,
            "severity": self.severity,
            "evidence_id": self.evidence_id,
            "line_number": self.line_number,
            "process": self.process,
            "hostname": self.hostname,
            "raw_log": self.raw_log,
            "details": dict(self.details),
        }


@dataclass
class DetectionFinding:
    """Output of a transparent rule-based detection."""

    detection_id: str
    rule_id: str
    detection_name: str
    severity: str
    timestamp: datetime
    related_ip: Optional[str]
    related_username: Optional[str]
    explanation: str
    supporting_evidence_ids: list[str]
    correlated_event_count: int
    confidence_level: str
    end_timestamp: Optional[datetime] = None
    supporting_event_ids: list[str] = field(default_factory=list)
    category: str = ""
    observations: list[str] = field(default_factory=list)
    hypotheses: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "detection_id": self.detection_id,
            "rule_id": self.rule_id,
            "detection_name": self.detection_name,
            "severity": self.severity,
            "timestamp": self.timestamp.isoformat(),
            "end_timestamp": self.end_timestamp.isoformat() if self.end_timestamp else None,
            "related_ip": self.related_ip,
            "related_username": self.related_username,
            "explanation": self.explanation,
            "supporting_evidence_ids": list(self.supporting_evidence_ids),
            "supporting_event_ids": list(self.supporting_event_ids),
            "correlated_event_count": self.correlated_event_count,
            "confidence_level": self.confidence_level,
            "category": self.category,
            "observations": list(self.observations),
            "hypotheses": list(self.hypotheses),
        }


@dataclass
class CorrelatedGroup:
    """Independent group of correlated forensic events and reconstructed sequence."""

    group_id: str
    title: str
    primary_ip: Optional[str]
    primary_usernames: list[str]
    start_time: datetime
    end_time: datetime
    sources: list[str]
    event_ids: list[str]
    detection_ids: list[str]
    evidence_ids: list[str]
    event_count: int
    highest_severity: str
    reconstructed_sequence: list[str]
    sequence_summary: str
    assessment_note: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "group_id": self.group_id,
            "title": self.title,
            "primary_ip": self.primary_ip,
            "primary_usernames": list(self.primary_usernames),
            "start_time": self.start_time.isoformat(),
            "end_time": self.end_time.isoformat(),
            "sources": list(self.sources),
            "event_ids": list(self.event_ids),
            "detection_ids": list(self.detection_ids),
            "evidence_ids": list(self.evidence_ids),
            "event_count": self.event_count,
            "highest_severity": self.highest_severity,
            "reconstructed_sequence": list(self.reconstructed_sequence),
            "sequence_summary": self.sequence_summary,
            "assessment_note": self.assessment_note,
        }


@dataclass
class TimelineEntry:
    """Single chronological entry in the reconstructed incident timeline."""

    timestamp: datetime
    event_id: str
    evidence_id: str
    line_number: int
    source: str
    event_type: str
    severity: str
    source_ip: Optional[str]
    username: Optional[str]
    summary: str
    raw_log: str
    group_ids: list[str] = field(default_factory=list)
    detection_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp.isoformat(),
            "event_id": self.event_id,
            "evidence_id": self.evidence_id,
            "line_number": self.line_number,
            "source": self.source,
            "event_type": self.event_type,
            "severity": self.severity,
            "source_ip": self.source_ip,
            "username": self.username,
            "summary": self.summary,
            "raw_log": self.raw_log,
            "group_ids": list(self.group_ids),
            "detection_ids": list(self.detection_ids),
        }


@dataclass
class InvestigationReport:
    """Structured post-incident report separating observations, hypotheses, and conclusions."""

    generated_at: datetime
    summary_metrics: dict[str, Any]
    evidence_files: list[dict[str, Any]]
    observations: list[str]
    hypotheses: list[str]
    conclusions: list[str]
    suspected_entry_points: list[dict[str, Any]]
    suspicious_ips: list[dict[str, Any]]
    potentially_affected_accounts: list[dict[str, Any]]
    detections: list[dict[str, Any]]
    correlated_groups: list[dict[str, Any]]
    chronological_timeline: list[dict[str, Any]]
    supporting_evidence_references: list[dict[str, Any]]
    limitations: list[str]
    recommendations: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at.isoformat(),
            "summary_metrics": dict(self.summary_metrics),
            "evidence_files": list(self.evidence_files),
            "observations": list(self.observations),
            "hypotheses": list(self.hypotheses),
            "conclusions": list(self.conclusions),
            "suspected_entry_points": list(self.suspected_entry_points),
            "suspicious_ips": list(self.suspicious_ips),
            "potentially_affected_accounts": list(self.potentially_affected_accounts),
            "detections": list(self.detections),
            "correlated_groups": list(self.correlated_groups),
            "chronological_timeline": list(self.chronological_timeline),
            "supporting_evidence_references": list(self.supporting_evidence_references),
            "limitations": list(self.limitations),
            "recommendations": list(self.recommendations),
        }
