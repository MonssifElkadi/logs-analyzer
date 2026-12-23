"""Builds evidence-backed DFIR investigation reports from pipeline outputs."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from core.schema import (
    CorrelatedGroup,
    DetectionFinding,
    EvidenceFile,
    InvestigationReport,
    NormalizedEvent,
    ParseError,
    TimelineEntry,
    max_severity,
)


class InvestigationReportBuilder:
    """Constructs structured post-incident reports with clear epistemic boundaries."""

    def build(
        self,
        evidence_files: list[EvidenceFile],
        events: list[NormalizedEvent],
        parse_errors: list[ParseError],
        findings: list[DetectionFinding],
        groups: list[CorrelatedGroup],
        timeline: list[TimelineEntry],
    ) -> InvestigationReport:
        unique_ips = sorted({e.source_ip for e in events if e.source_ip})
        unique_users = sorted({e.username for e in events if e.username})
        high_sev_findings = [f for f in findings if f.severity in {"high", "critical"}]

        summary_metrics: dict[str, Any] = {
            "total_uploaded_files": len(evidence_files),
            "total_parsed_events": len(events),
            "total_parse_errors": len(parse_errors),
            "total_suspicious_findings": len(findings),
            "high_severity_findings": len(high_sev_findings),
            "unique_ip_addresses": len(unique_ips),
            "unique_usernames": len(unique_users),
            "correlated_activity_groups": len(groups),
            "time_range_start": events[0].timestamp.isoformat() if events else None,
            "time_range_end": events[-1].timestamp.isoformat() if events else None,
        }

        observations = self._build_observations(evidence_files, events, parse_errors, findings)
        hypotheses = self._build_hypotheses(findings, groups)
        conclusions = self._build_conclusions(findings, groups, parse_errors)
        suspected_entry_points = self._build_entry_points(findings)
        suspicious_ips = self._build_suspicious_ips(events, findings)
        affected_accounts = self._build_affected_accounts(events, findings)
        supporting_refs = self._build_evidence_references(evidence_files, findings)
        limitations = self._build_limitations(evidence_files, parse_errors)
        recommendations = self._build_recommendations(findings, affected_accounts, suspicious_ips)

        return InvestigationReport(
            generated_at=datetime.now(timezone.utc),
            summary_metrics=summary_metrics,
            evidence_files=[ev.to_metadata_dict() for ev in evidence_files],
            observations=observations,
            hypotheses=hypotheses,
            conclusions=conclusions,
            suspected_entry_points=suspected_entry_points,
            suspicious_ips=suspicious_ips,
            potentially_affected_accounts=affected_accounts,
            detections=[f.to_dict() for f in findings],
            correlated_groups=[g.to_dict() for g in groups],
            chronological_timeline=[t.to_dict() for t in timeline],
            supporting_evidence_references=supporting_refs,
            limitations=limitations,
            recommendations=recommendations,
        )

    @staticmethod
    def _build_observations(
        evidence_files: list[EvidenceFile],
        events: list[NormalizedEvent],
        parse_errors: list[ParseError],
        findings: list[DetectionFinding],
    ) -> list[str]:
        obs: list[str] = [
            f"Ingested {len(evidence_files)} evidence file(s), yielding {len(events)} normalized events and {len(parse_errors)} unparsed line(s)."
        ]
        if events:
            obs.append(
                f"Observed event timestamps span from {events[0].timestamp.isoformat()} to {events[-1].timestamp.isoformat()} (UTC)."
            )
        for f in findings:
            for item in f.observations:
                obs.append(f"[{f.detection_id}] {item}")
        return obs

    @staticmethod
    def _build_hypotheses(
        findings: list[DetectionFinding],
        groups: list[CorrelatedGroup],
    ) -> list[str]:
        hyps: list[str] = []
        for grp in groups:
            hyps.append(
                f"[{grp.group_id}] Candidate activity sequence ({grp.sequence_summary}) involving "
                f"{grp.primary_ip or 'local host'} and account(s) {', '.join(grp.primary_usernames) or 'none identified'}."
            )
        for f in findings:
            for item in f.hypotheses:
                hyps.append(f"[{f.detection_id}] {item}")
        if not hyps:
            hyps.append("No rule-based suspicious hypotheses were generated from the current evidence set.")
        return hyps

    @staticmethod
    def _build_conclusions(
        findings: list[DetectionFinding],
        groups: list[CorrelatedGroup],
        parse_errors: list[ParseError],
    ) -> list[str]:
        if not findings:
            conclusions = [
                "No rule-based detections triggered under the configured thresholds.",
                "Absence of detections in available logs does not guarantee absence of compromise outside log coverage.",
            ]
        else:
            high_count = sum(1 for f in findings if f.severity in {"high", "critical"})
            conclusions = [
                f"Rule-based analysis produced {len(findings)} finding(s) ({high_count} high/critical) grouped into {len(groups)} independent activity cluster(s).",
                "Detected indicators require corroboration against host artifacts, authorized change records, and network telemetry before confirming compromise.",
            ]
        if parse_errors:
            conclusions.append(
                f"{len(parse_errors)} log line(s) could not be automatically parsed and must be manually reviewed in Evidence Explorer."
            )
        return conclusions

    @staticmethod
    def _build_entry_points(findings: list[DetectionFinding]) -> list[dict[str, Any]]:
        entry_points: list[dict[str, Any]] = []
        for f in findings:
            if f.rule_id in {"RULE-02", "RULE-05"} or (
                f.rule_id == "RULE-06" and "auth_success" in f.explanation.lower()
            ):
                entry_points.append(
                    {
                        "detection_id": f.detection_id,
                        "vector": f.detection_name,
                        "source_ip": f.related_ip,
                        "username": f.related_username,
                        "timestamp": f.timestamp.isoformat(),
                        "confidence": f.confidence_level,
                        "evidence_ids": f.supporting_evidence_ids,
                        "assessment": "Suspected entry point candidate requiring verification.",
                    }
                )
        return entry_points

    @staticmethod
    def _build_suspicious_ips(
        events: list[NormalizedEvent],
        findings: list[DetectionFinding],
    ) -> list[dict[str, Any]]:
        ip_findings: dict[str, list[DetectionFinding]] = defaultdict(list)
        for f in findings:
            if f.related_ip:
                ip_findings[f.related_ip].append(f)

        ip_events: dict[str, list[NormalizedEvent]] = defaultdict(list)
        for ev in events:
            if ev.source_ip:
                ip_events[ev.source_ip].append(ev)

        rows: list[dict[str, Any]] = []
        for ip, flist in sorted(ip_findings.items()):
            ev_list = ip_events.get(ip, [])
            rows.append(
                {
                    "ip_address": ip,
                    "finding_count": len(flist),
                    "highest_severity": max_severity([f.severity for f in flist]),
                    "event_count": len(ev_list),
                    "rules_triggered": sorted({f.rule_id for f in flist}),
                    "sources": sorted({e.source for e in ev_list}),
                    "evidence_ids": sorted({eid for f in flist for eid in f.supporting_evidence_ids}),
                }
            )
        rows.sort(key=lambda r: (r["finding_count"], r["event_count"]), reverse=True)
        return rows

    @staticmethod
    def _build_affected_accounts(
        events: list[NormalizedEvent],
        findings: list[DetectionFinding],
    ) -> list[dict[str, Any]]:
        user_findings: dict[str, list[DetectionFinding]] = defaultdict(list)
        for f in findings:
            if f.related_username:
                user_findings[f.related_username].append(f)

        user_events: dict[str, list[NormalizedEvent]] = defaultdict(list)
        for ev in events:
            if ev.username:
                user_events[ev.username].append(ev)

        rows: list[dict[str, Any]] = []
        for user, flist in sorted(user_findings.items()):
            ev_list = user_events.get(user, [])
            rows.append(
                {
                    "username": user,
                    "finding_count": len(flist),
                    "highest_severity": max_severity([f.severity for f in flist]),
                    "event_count": len(ev_list),
                    "observed_event_types": sorted({e.event_type for e in ev_list}),
                    "rules_triggered": sorted({f.rule_id for f in flist}),
                    "evidence_ids": sorted({eid for f in flist for eid in f.supporting_evidence_ids}),
                }
            )
        rows.sort(key=lambda r: (r["finding_count"], r["event_count"]), reverse=True)
        return rows

    @staticmethod
    def _build_evidence_references(
        evidence_files: list[EvidenceFile],
        findings: list[DetectionFinding],
    ) -> list[dict[str, Any]]:
        referenced_ids = {eid for f in findings for eid in f.supporting_evidence_ids}
        refs: list[dict[str, Any]] = []
        for ev in evidence_files:
            refs.append(
                {
                    "evidence_id": ev.evidence_id,
                    "filename": ev.filename,
                    "sha256": ev.sha256,
                    "detected_format": ev.detected_format,
                    "line_count": ev.line_count,
                    "referenced_in_findings": ev.evidence_id in referenced_ids,
                }
            )
        return refs

    @staticmethod
    def _build_limitations(
        evidence_files: list[EvidenceFile],
        parse_errors: list[ParseError],
    ) -> list[str]:
        limitations = [
            "Analysis is strictly rule-based and limited to the uploaded log files; unlogged host/network activity is not visible.",
            "Traditional RFC 3164 syslog/auth.log timestamps omit year and timezone; timestamps without explicit timezone are normalized to UTC using the configured reference year.",
            "Correlated groups reflect temporal and entity overlap, which does not establish causal proof without host artifact corroboration.",
        ]
        if parse_errors:
            limitations.append(
                f"{len(parse_errors)} malformed or unrecognized line(s) were excluded from automated detection and preserved for manual inspection."
            )
        if any(e.detected_format == "unknown" for e in evidence_files):
            limitations.append(
                "One or more uploaded files had an unrecognized log format and could not be parsed automatically."
            )
        return limitations

    @staticmethod
    def _build_recommendations(
        findings: list[DetectionFinding],
        affected_accounts: list[dict[str, Any]],
        suspicious_ips: list[dict[str, Any]],
    ) -> list[str]:
        recs: list[str] = []
        rules = {f.rule_id for f in findings}
        if "RULE-01" in rules or "RULE-02" in rules:
            recs.append(
                "Verify SSH authentication logs, check `~/.ssh/authorized_keys` for flagged accounts, and rotate credentials/keys for accounts with successful logins after failures."
            )
        if "RULE-03" in rules:
            recs.append(
                "Audit `/etc/sudoers`, `/etc/sudoers.d/`, and shell histories for commands executed during flagged privilege escalation events."
            )
        if "RULE-04" in rules:
            recs.append(
                "Inspect `/etc/passwd`, `/etc/shadow`, and `/etc/group` to confirm whether newly created accounts were authorized."
            )
        if "RULE-05" in rules:
            recs.append(
                "Review web server error logs, application logs, and web root integrity for directories targeted by 404 enumeration or injection probes."
            )
        if "RULE-06" in rules:
            recs.append(
                "Cross-check firewall, IDS/IPS, and DNS/NetFlow logs for external IPs appearing across multiple log sources."
            )
        if affected_accounts:
            accts = ", ".join(a["username"] for a in affected_accounts[:5])
            recs.append(f"Prioritize forensic triage on potentially affected accounts: {accts}.")
        if suspicious_ips:
            ips = ", ".join(i["ip_address"] for i in suspicious_ips[:5])
            recs.append(f"Evaluate blocking or threat-intelligence enrichment for flagged external IPs: {ips}.")
        if not recs:
            recs.append("Retain SHA-256 evidence hashes and archive raw logs if further host telemetry becomes available.")
        return recs
