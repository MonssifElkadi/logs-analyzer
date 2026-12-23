"""Downloadable JSON and CSV exporters for TraceBack investigation artifacts."""

from __future__ import annotations

import csv
import io
import json

from core.schema import DetectionFinding, InvestigationReport, NormalizedEvent


def export_report_json(report: InvestigationReport) -> str:
    """Serialize InvestigationReport to formatted JSON."""
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def export_events_csv(events: list[NormalizedEvent]) -> str:
    """Serialize normalized events to CSV string."""
    fieldnames = [
        "event_id",
        "timestamp",
        "source",
        "event_type",
        "source_ip",
        "destination_ip",
        "username",
        "action",
        "status",
        "severity",
        "evidence_id",
        "line_number",
        "process",
        "hostname",
        "raw_log",
    ]
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    for ev in events:
        row = ev.to_dict()
        row.pop("details", None)
        writer.writerow(row)
    return buf.getvalue()


def export_findings_csv(findings: list[DetectionFinding]) -> str:
    """Serialize detection findings to CSV string."""
    fieldnames = [
        "detection_id",
        "rule_id",
        "detection_name",
        "severity",
        "timestamp",
        "end_timestamp",
        "related_ip",
        "related_username",
        "confidence_level",
        "correlated_event_count",
        "supporting_evidence_ids",
        "supporting_event_ids",
        "category",
        "explanation",
    ]
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    for f in findings:
        writer.writerow(
            {
                "detection_id": f.detection_id,
                "rule_id": f.rule_id,
                "detection_name": f.detection_name,
                "severity": f.severity,
                "timestamp": f.timestamp.isoformat(),
                "end_timestamp": f.end_timestamp.isoformat() if f.end_timestamp else "",
                "related_ip": f.related_ip or "",
                "related_username": f.related_username or "",
                "confidence_level": f.confidence_level,
                "correlated_event_count": f.correlated_event_count,
                "supporting_evidence_ids": ";".join(f.supporting_evidence_ids),
                "supporting_event_ids": ";".join(f.supporting_event_ids),
                "category": f.category,
                "explanation": f.explanation,
            }
        )
    return buf.getvalue()
