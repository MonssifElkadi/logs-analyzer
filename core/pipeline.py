"""End-to-end TraceBack DFIR investigation pipeline orchestrator."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Optional

from core.correlation import CorrelationConfig, CorrelationEngine, IncidentTimelineReconstructor
from core.detection import DetectionConfig, DetectionEngine
from core.ingestion import (
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_MAX_TOTAL_BYTES,
    EvidenceIngestor,
    RawUploadedInput,
)
from core.normalizer import EventNormalizer
from core.parsers import get_parser_for_format
from core.reporting import InvestigationReportBuilder
from core.schema import (
    CorrelatedGroup,
    DetectionFinding,
    EvidenceFile,
    InvestigationReport,
    NormalizedEvent,
    ParseError,
    TimelineEntry,
)


@dataclass(frozen=True)
class InvestigationConfig:
    """Configuration for an end-to-end TraceBack investigation run."""

    detection: DetectionConfig = field(default_factory=DetectionConfig)
    correlation: CorrelationConfig = field(default_factory=CorrelationConfig)
    reference_year: Optional[int] = None
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES


@dataclass
class InvestigationResult:
    """Complete immutable outputs of a TraceBack analysis run."""

    evidence_files: list[EvidenceFile]
    ingestion_warnings: list[str]
    events: list[NormalizedEvent]
    parse_errors: list[ParseError]
    findings: list[DetectionFinding]
    correlated_groups: list[CorrelatedGroup]
    timeline: list[TimelineEntry]
    report: InvestigationReport


class TraceBackPipeline:
    """Orchestrates evidence ingestion, parsing, normalization, detection, correlation, and reporting."""

    def __init__(self, config: Optional[InvestigationConfig] = None) -> None:
        self.config = config or InvestigationConfig()
        self.ingestor = EvidenceIngestor(
            max_file_bytes=self.config.max_file_bytes,
            max_total_bytes=self.config.max_total_bytes,
        )
        self.normalizer = EventNormalizer()
        self.detection_engine = DetectionEngine(config=self.config.detection)
        self.correlation_engine = CorrelationEngine(config=self.config.correlation)
        self.timeline_reconstructor = IncidentTimelineReconstructor()
        self.report_builder = InvestigationReportBuilder()

    def analyze_inputs(self, inputs: Iterable[RawUploadedInput]) -> InvestigationResult:
        """Run full post-incident DFIR pipeline on uploaded raw inputs."""
        evidence_files, warnings = self.ingestor.ingest_files(inputs)

        raw_events: list[NormalizedEvent] = []
        parse_errors: list[ParseError] = []

        for evidence in evidence_files:
            parser = get_parser_for_format(
                evidence.detected_format,
                reference_year=self.config.reference_year,
            )
            if parser is None:
                warnings.append(
                    f"Evidence '{evidence.filename}' ({evidence.evidence_id}) had unknown format; preserved for manual inspection."
                )
                for line_no, raw_line in enumerate(evidence.raw_lines, start=1):
                    if raw_line.strip():
                        parse_errors.append(
                            ParseError(
                                evidence_id=evidence.evidence_id,
                                filename=evidence.filename,
                                line_number=line_no,
                                raw_line=raw_line,
                                reason="Unsupported or unrecognized log file format",
                                source_format=evidence.detected_format,
                            )
                        )
                continue

            parsed_events, file_errors = parser.parse_evidence(evidence)
            raw_events.extend(parsed_events)
            parse_errors.extend(file_errors)

        normalized_events = self.normalizer.normalize_batch(raw_events)
        findings = self.detection_engine.run(normalized_events)
        groups = self.correlation_engine.correlate(normalized_events, findings)
        timeline = self.timeline_reconstructor.build_timeline(normalized_events, findings, groups)
        report = self.report_builder.build(
            evidence_files=evidence_files,
            events=normalized_events,
            parse_errors=parse_errors,
            findings=findings,
            groups=groups,
            timeline=timeline,
        )

        return InvestigationResult(
            evidence_files=evidence_files,
            ingestion_warnings=warnings,
            events=normalized_events,
            parse_errors=parse_errors,
            findings=findings,
            correlated_groups=groups,
            timeline=timeline,
            report=report,
        )
