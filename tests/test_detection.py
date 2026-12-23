"""Tests for all 6 rule-based detections."""

from __future__ import annotations

from pathlib import Path

from core.detection import DetectionConfig
from core.ingestion import RawUploadedInput
from core.pipeline import InvestigationConfig, TraceBackPipeline

SAMPLE_DIR = Path(__file__).resolve().parent.parent / "sample_logs"


def test_all_six_detection_rules_trigger_on_sample_logs() -> None:
    inputs = [
        RawUploadedInput(filename=p.name, content_bytes=p.read_bytes())
        for p in sorted(SAMPLE_DIR.iterdir())
        if p.is_file()
    ]
    pipeline = TraceBackPipeline(
        config=InvestigationConfig(
            detection=DetectionConfig(
                failure_threshold=5,
                failure_window_minutes=10,
                brute_success_prior_failures=3,
                brute_success_window_minutes=30,
                account_creation_lookback_minutes=60,
                http_404_threshold=8,
                http_window_minutes=10,
                cross_source_window_minutes=30,
            ),
            reference_year=2026,
        )
    )
    result = pipeline.analyze_inputs(inputs)

    triggered_rules = {f.rule_id for f in result.findings}
    assert triggered_rules == {"RULE-01", "RULE-02", "RULE-03", "RULE-04", "RULE-05", "RULE-06"}

    for finding in result.findings:
        assert finding.detection_id.startswith("DET-")
        assert finding.supporting_evidence_ids
        assert finding.correlated_event_count >= 1
        assert finding.confidence_level in {"Low", "Medium", "High"}
        assert finding.explanation


def test_benign_logs_do_not_produce_false_positives() -> None:
    benign_auth = "\n".join(
        [
            "Dec 23 09:05:10 web-01 sshd[1102]: Accepted publickey for alice from 10.0.14.22 port 51204 ssh2",
            "Dec 23 09:06:00 web-01 sshd[1103]: Failed password for bob from 10.0.14.25 port 51209 ssh2",
            "Dec 23 09:06:20 web-01 sshd[1104]: Accepted password for bob from 10.0.14.25 port 51210 ssh2",
        ]
    )
    benign_apache = "\n".join(
        [
            '192.0.2.15 - - [23/Dec/2026:09:02:10 +0000] "GET / HTTP/1.1" 200 4120 "-" "Mozilla/5.0"',
            '192.0.2.15 - - [23/Dec/2026:09:02:15 +0000] "GET /about HTTP/1.1" 200 2120 "-" "Mozilla/5.0"',
        ]
    )
    pipeline = TraceBackPipeline(config=InvestigationConfig(reference_year=2026))
    result = pipeline.analyze_inputs(
        [
            RawUploadedInput(filename="auth.log", content_bytes=benign_auth.encode("utf-8")),
            RawUploadedInput(filename="access.log", content_bytes=benign_apache.encode("utf-8")),
        ]
    )
    assert result.findings == []
    assert result.correlated_groups == []
