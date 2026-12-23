"""Chronological incident timeline reconstruction."""

from __future__ import annotations

from collections import defaultdict

from core.schema import CorrelatedGroup, DetectionFinding, NormalizedEvent, TimelineEntry


class IncidentTimelineReconstructor:
    """Builds a unified chronological timeline linking events, groups, and detections."""

    def build_timeline(
        self,
        events: list[NormalizedEvent],
        findings: list[DetectionFinding],
        groups: list[CorrelatedGroup],
    ) -> list[TimelineEntry]:
        event_to_groups: dict[str, list[str]] = defaultdict(list)
        for grp in groups:
            for eid in grp.event_ids:
                event_to_groups[eid].append(grp.group_id)

        event_to_detections: dict[str, list[str]] = defaultdict(list)
        for finding in findings:
            for eid in finding.supporting_event_ids:
                event_to_detections[eid].append(finding.detection_id)

        ordered = sorted(events, key=lambda e: (e.timestamp, e.evidence_id, e.line_number))
        timeline: list[TimelineEntry] = []

        for ev in ordered:
            summary = self._summarize_event(ev)
            timeline.append(
                TimelineEntry(
                    timestamp=ev.timestamp,
                    event_id=ev.event_id,
                    evidence_id=ev.evidence_id,
                    line_number=ev.line_number,
                    source=ev.source,
                    event_type=ev.event_type,
                    severity=ev.severity,
                    source_ip=ev.source_ip,
                    username=ev.username,
                    summary=summary,
                    raw_log=ev.raw_log,
                    group_ids=list(event_to_groups.get(ev.event_id, [])),
                    detection_ids=list(event_to_detections.get(ev.event_id, [])),
                )
            )

        return timeline

    @staticmethod
    def _summarize_event(ev: NormalizedEvent) -> str:
        parts = [f"[{ev.source}] {ev.action}"]
        if ev.username:
            parts.append(f"user={ev.username}")
        if ev.source_ip:
            parts.append(f"src={ev.source_ip}")
        if ev.details.get("command"):
            parts.append(f"cmd={ev.details['command']}")
        elif ev.details.get("http_status") is not None:
            parts.append(f"status={ev.details['http_status']}")
        else:
            parts.append(f"status={ev.status}")
        return " | ".join(parts)
