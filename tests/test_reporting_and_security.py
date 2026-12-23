"""Tests for JSON/CSV report exports, XSS neutralization, and epistemic boundaries."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from core.ingestion import RawUploadedInput
from core.normalizer import sanitize_display_text
from core.pipeline import InvestigationConfig, TraceBackPipeline
from core.reporting import export_events_csv, export_findings_csv, export_report_json

SAMPLE_DIR = Path(__file__).resolve().parent.parent / "sample_logs"


def test_exports_contain_actual_analysis_results() -> None:
    inputs = [
        RawUploadedInput(filename=p.name, content_bytes=p.read_bytes())
        for p in sorted(SAMPLE_DIR.iterdir())
        if p.is_file()
    ]
    pipeline = TraceBackPipeline(config=InvestigationConfig(reference_year=2026))
    result = pipeline.analyze_inputs(inputs)

    json_str = export_report_json(result.report)
    parsed_json = json.loads(json_str)
    assert parsed_json["summary_metrics"]["total_uploaded_files"] == 3
    assert parsed_json["summary_metrics"]["total_suspicious_findings"] == len(result.findings)
    assert len(parsed_json["detections"]) == len(result.findings)
    assert parsed_json["observations"]
    assert parsed_json["hypotheses"]
    assert parsed_json["conclusions"]
    assert parsed_json["limitations"]
    assert parsed_json["recommendations"]

    events_csv = export_events_csv(result.events)
    event_rows = list(csv.DictReader(io.StringIO(events_csv)))
    assert len(event_rows) == len(result.events)

    findings_csv = export_findings_csv(result.findings)
    finding_rows = list(csv.DictReader(io.StringIO(findings_csv)))
    assert len(finding_rows) == len(result.findings)


def test_html_payload_in_untrusted_log_is_escaped() -> None:
    malicious_apache = (
        '203.0.113.55 - - [23/Dec/2026:11:00:00 +0000] '
        '"GET /<script>alert(1)</script> HTTP/1.1" 404 123 "-" "<img src=x onerror=alert(1)>"\n'
    )
    pipeline = TraceBackPipeline(config=InvestigationConfig(reference_year=2026))
    result = pipeline.analyze_inputs(
        [RawUploadedInput(filename="xss_access.log", content_bytes=malicious_apache.encode("utf-8"))]
    )
    assert len(result.events) == 1
    escaped = sanitize_display_text(result.events[0].raw_log)
    assert "<script>" not in escaped
    assert "&lt;script&gt;" in escaped
