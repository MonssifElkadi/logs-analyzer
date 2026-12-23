"""Tests for the reserved future AI integration interface."""

from __future__ import annotations

from pathlib import Path

import pytest

from ai import AIInvestigationContext, NoOpAIAssistant
from core.ingestion import RawUploadedInput
from core.pipeline import InvestigationConfig, TraceBackPipeline

SAMPLE_DIR = Path(__file__).resolve().parent.parent / "sample_logs"


def test_ai_context_is_read_only_and_noop_assistant_disabled_in_mvp() -> None:
    inputs = [
        RawUploadedInput(filename=p.name, content_bytes=p.read_bytes())
        for p in sorted(SAMPLE_DIR.iterdir())
        if p.is_file()
    ]
    result = TraceBackPipeline(config=InvestigationConfig(reference_year=2026)).analyze_inputs(inputs)
    ctx = AIInvestigationContext.from_investigation_result(result)

    assert len(ctx.normalized_events) == len(result.events)
    assert len(ctx.detection_findings) == len(result.findings)
    assert len(ctx.correlated_groups) == len(result.correlated_groups)
    assert len(ctx.incident_timeline) == len(result.timeline)
    assert len(ctx.evidence_references) == len(result.evidence_files)

    assistant = NoOpAIAssistant()
    with pytest.raises(NotImplementedError):
        assistant.summarize_incident(ctx)
    with pytest.raises(NotImplementedError):
        assistant.explain_finding(ctx, result.findings[0].detection_id)
    with pytest.raises(NotImplementedError):
        assistant.propose_next_steps(ctx)
