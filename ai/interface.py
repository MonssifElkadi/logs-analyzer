"""Clean read-only interface for future AI-assisted forensic explanation.

Invariants:
- Receives immutable snapshots of normalized events, detections, correlated groups,
  incident timelines, and evidence references.
- Must never modify original rule-based detection results or invent evidence.
- Not implemented in the MVP (rule-based only).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Mapping

from core.pipeline import InvestigationResult


@dataclass(frozen=True)
class AIInvestigationContext:
    """Immutable, read-only forensic context passed to a future AI assistant."""

    normalized_events: tuple[Mapping[str, Any], ...]
    detection_findings: tuple[Mapping[str, Any], ...]
    correlated_groups: tuple[Mapping[str, Any], ...]
    incident_timeline: tuple[Mapping[str, Any], ...]
    evidence_references: tuple[Mapping[str, Any], ...]

    @classmethod
    def from_investigation_result(cls, result: InvestigationResult) -> "AIInvestigationContext":
        """Create an isolated read-only snapshot from an InvestigationResult."""
        return cls(
            normalized_events=tuple(ev.to_dict() for ev in result.events),
            detection_findings=tuple(f.to_dict() for f in result.findings),
            correlated_groups=tuple(g.to_dict() for g in result.correlated_groups),
            incident_timeline=tuple(t.to_dict() for t in result.timeline),
            evidence_references=tuple(ev.to_metadata_dict() for ev in result.evidence_files),
        )


@dataclass(frozen=True)
class AIInsightResponse:
    """Structured response contract for future AI explanation helpers."""

    summary: str
    explanation: str
    evidence_citations: tuple[str, ...]
    proposed_next_steps: tuple[str, ...]
    disclaimer: str = (
        "AI-generated narrative only. Does not modify deterministic detection results or constitute new evidence."
    )


class BaseAIAssistant(ABC):
    """Abstract contract for future AI investigation assistants."""

    @abstractmethod
    def summarize_incident(self, context: AIInvestigationContext) -> AIInsightResponse:
        """Summarize correlated findings and timelines using only provided evidence references."""

    @abstractmethod
    def explain_finding(self, context: AIInvestigationContext, detection_id: str) -> AIInsightResponse:
        """Explain an existing rule-based detection finding in plain language."""

    @abstractmethod
    def propose_next_steps(self, context: AIInvestigationContext) -> tuple[str, ...]:
        """Propose defensive DFIR verification and containment steps."""


class NoOpAIAssistant(BaseAIAssistant):
    """MVP placeholder confirming AI execution is intentionally disabled."""

    def summarize_incident(self, context: AIInvestigationContext) -> AIInsightResponse:
        raise NotImplementedError("AI assistant is reserved for post-MVP integration.")

    def explain_finding(self, context: AIInvestigationContext, detection_id: str) -> AIInsightResponse:
        raise NotImplementedError("AI assistant is reserved for post-MVP integration.")

    def propose_next_steps(self, context: AIInvestigationContext) -> tuple[str, ...]:
        raise NotImplementedError("AI assistant is reserved for post-MVP integration.")
