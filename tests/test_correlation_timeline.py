"""Tests for correlation independence and chronological timeline reconstruction."""

from __future__ import annotations

from pathlib import Path

from core.ingestion import RawUploadedInput
from core.pipeline import InvestigationConfig, TraceBackPipeline

SAMPLE_DIR = Path(__file__).resolve().parent.parent / "sample_logs"


def test_independent_suspicious_groups_remain_separated() -> None:
    inputs = [
        RawUploadedInput(filename=p.name, content_bytes=p.read_bytes())
        for p in sorted(SAMPLE_DIR.iterdir())
        if p.is_file()
    ]
    pipeline = TraceBackPipeline(config=InvestigationConfig(reference_year=2026))
    result = pipeline.analyze_inputs(inputs)

    # Should produce multiple independent groups:
    # - 198.51.100.44 (SSH brute force)
    # - 203.0.113.88 / deploy / svc_backup (web probe + SSH brute-success + sudo + useradd + syslog)
    # - 198.51.100.99 (independent Nikto/404/SQLi/traversal web scanner)
    assert len(result.correlated_groups) >= 3

    group_ips = {g.primary_ip for g in result.correlated_groups if g.primary_ip}
    assert {"198.51.100.44", "203.0.113.88", "198.51.100.99"}.issubset(group_ips)

    deploy_group = next(g for g in result.correlated_groups if g.primary_ip == "203.0.113.88")
    joined_seq = " ".join(deploy_group.reconstructed_sequence)
    assert "Repeated authentication failures" in joined_seq
    assert "Successful authentication" in joined_seq
    assert "Privileged command execution" in joined_seq
    assert "New account creation" in joined_seq

    # Timeline must be strictly non-decreasing chronologically
    timestamps = [entry.timestamp for entry in result.timeline]
    assert timestamps == sorted(timestamps)
