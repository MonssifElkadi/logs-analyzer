"""Tests for evidence ingestion, hashing, format detection, and security limits."""

from __future__ import annotations

import hashlib

import pytest

from core.ingestion import EvidenceIngestor, IngestionError, RawUploadedInput, detect_log_format


def test_detect_log_format_variants() -> None:
    auth_lines = [
        "Dec 23 10:21:05 host sshd[123]: Failed password for deploy from 203.0.113.88 port 53210 ssh2"
    ]
    syslog_lines = [
        "Dec 23 10:15:11 host systemd[1]: Started Daily apt download activities."
    ]
    apache_lines = [
        '192.0.2.15 - - [23/Dec/2026:09:02:10 +0000] "GET / HTTP/1.1" 200 4120 "-" "Mozilla/5.0"'
    ]
    assert detect_log_format(auth_lines, "unknown.log") == "auth_log"
    assert detect_log_format(syslog_lines, "syslog") == "syslog"
    assert detect_log_format(apache_lines, "access.log") == "apache_access"


def test_ingest_preserves_raw_content_and_computes_sha256() -> None:
    payload = b"Dec 23 10:15:11 host systemd[1]: Started service.\n"
    expected_hash = hashlib.sha256(payload).hexdigest()

    ingestor = EvidenceIngestor()
    files, warnings = ingestor.ingest_files(
        [RawUploadedInput(filename="../dir/syslog", content_bytes=payload)]
    )

    assert len(files) == 1
    assert not warnings
    ev = files[0]
    assert ev.evidence_id == "EVD-001"
    assert ev.filename == "syslog"
    assert ev.sha256 == expected_hash
    assert ev.raw_content == payload.decode("utf-8")
    assert ev.line_count == 1


def test_ingest_enforces_size_limits() -> None:
    ingestor = EvidenceIngestor(max_file_bytes=10, max_total_bytes=20)
    with pytest.raises(IngestionError):
        ingestor.ingest_files(
            [RawUploadedInput(filename="big.log", content_bytes=b"0123456789abcdef")]
        )
