"""Correlates normalized events and detections into independent suspicious activity groups."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta
from typing import Optional

from core.schema import CorrelatedGroup, DetectionFinding, NormalizedEvent, max_severity

_GENERIC_SYSTEM_ACCOUNTS = {"root", "nobody", "www-data", "daemon", "systemd-network", "syslog"}


@dataclass(frozen=True)
class CorrelationConfig:
    """Configurable correlation time window."""

    correlation_window_minutes: int = 45


class _UnionFind:
    def __init__(self, n: int) -> None:
        self.parent = list(range(n))

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


class CorrelationEngine:
    """Groups related events into independent suspicious activity groups without over-merging."""

    def __init__(self, config: Optional[CorrelationConfig] = None) -> None:
        self.config = config or CorrelationConfig()

    def correlate(
        self,
        events: list[NormalizedEvent],
        findings: list[DetectionFinding],
    ) -> list[CorrelatedGroup]:
        """Cluster detections and supporting/contextual events into independent groups."""
        if not findings:
            return []

        event_by_id = {ev.event_id: ev for ev in events}
        window = timedelta(minutes=self.config.correlation_window_minutes)
        n = len(findings)
        uf = _UnionFind(n)

        # Merge two findings only when they share supporting events, or share an IP / specific username within the window
        for i in range(n):
            fi = findings[i]
            fi_events = set(fi.supporting_event_ids)
            fi_start = fi.timestamp
            fi_end = fi.end_timestamp or fi.timestamp
            for j in range(i + 1, n):
                fj = findings[j]
                fj_events = set(fj.supporting_event_ids)
                fj_start = fj.timestamp
                fj_end = fj.end_timestamp or fj.timestamp

                # Check temporal overlap within configurable correlation window
                gap = max(fi_start, fj_start) - min(fi_end, fj_end)
                if gap > window:
                    continue

                shares_event = bool(fi_events & fj_events)
                shares_ip = bool(fi.related_ip and fj.related_ip and fi.related_ip == fj.related_ip)
                shares_specific_user = bool(
                    fi.related_username
                    and fj.related_username
                    and fi.related_username == fj.related_username
                    and fi.related_username.lower() not in _GENERIC_SYSTEM_ACCOUNTS
                )
                if shares_event or shares_ip or shares_specific_user:
                    uf.union(i, j)

        clusters: dict[int, list[DetectionFinding]] = defaultdict(list)
        for idx, finding in enumerate(findings):
            clusters[uf.find(idx)].append(finding)

        groups: list[CorrelatedGroup] = []
        ordered_clusters = sorted(
            clusters.values(),
            key=lambda cl: min(f.timestamp for f in cl),
        )

        for grp_idx, cluster_findings in enumerate(ordered_clusters, start=1):
            group_event_ids: set[str] = set()
            cluster_ips: set[str] = set()
            cluster_users: set[str] = set()

            for f in cluster_findings:
                group_event_ids.update(f.supporting_event_ids)
                if f.related_ip:
                    cluster_ips.add(f.related_ip)
                if f.related_username:
                    cluster_users.add(f.related_username)

            core_events = [event_by_id[eid] for eid in group_event_ids if eid in event_by_id]
            if not core_events:
                continue

            start_time = min(e.timestamp for e in core_events)
            end_time = max(e.timestamp for e in core_events)

            # Attach closely related contextual events matching group IP or non-generic usernames in window
            non_generic_users = {u for u in cluster_users if u.lower() not in _GENERIC_SYSTEM_ACCOUNTS}
            for ev in events:
                if ev.event_id in group_event_ids:
                    continue
                if ev.timestamp < (start_time - window) or ev.timestamp > (end_time + window):
                    continue
                ip_match = bool(ev.source_ip and ev.source_ip in cluster_ips)
                user_match = bool(ev.username and ev.username in non_generic_users)
                if ip_match or user_match:
                    group_event_ids.add(ev.event_id)

            group_events = sorted(
                [event_by_id[eid] for eid in group_event_ids if eid in event_by_id],
                key=lambda e: (e.timestamp, e.event_id),
            )

            primary_ip = self._pick_primary_ip(cluster_findings, group_events)
            usernames = list(
                dict.fromkeys(
                    [u for u in (e.username for e in group_events) if u]
                    + [f.related_username for f in cluster_findings if f.related_username]
                )
            )
            sources = list(dict.fromkeys(e.source for e in group_events))
            evidence_ids = list(dict.fromkeys(e.evidence_id for e in group_events))
            detection_ids = [f.detection_id for f in sorted(cluster_findings, key=lambda x: x.timestamp)]
            highest_sev = max_severity([f.severity for f in cluster_findings])

            sequence = self._reconstruct_sequence(group_events, cluster_findings)
            title = self._build_group_title(grp_idx, primary_ip, usernames, sequence)
            sequence_summary = " -> ".join(step.split(". ", 1)[-1] for step in sequence) if sequence else "Isolated suspicious activity"

            groups.append(
                CorrelatedGroup(
                    group_id=f"INC-GRP-{grp_idx:03d}",
                    title=title,
                    primary_ip=primary_ip,
                    primary_usernames=usernames,
                    start_time=group_events[0].timestamp,
                    end_time=group_events[-1].timestamp,
                    sources=sources,
                    event_ids=[e.event_id for e in group_events],
                    detection_ids=detection_ids,
                    evidence_ids=evidence_ids,
                    event_count=len(group_events),
                    highest_severity=highest_sev,
                    reconstructed_sequence=sequence,
                    sequence_summary=sequence_summary,
                    assessment_note=(
                        "Correlated based on shared IP/account/time proximity; represents a candidate activity "
                        "cluster for analyst verification rather than confirmed attribution."
                    ),
                )
            )

        return groups

    @staticmethod
    def _pick_primary_ip(
        findings: list[DetectionFinding], events: list[NormalizedEvent]
    ) -> Optional[str]:
        counts: dict[str, int] = defaultdict(int)
        for f in findings:
            if f.related_ip:
                counts[f.related_ip] += 5
        for ev in events:
            if ev.source_ip:
                counts[ev.source_ip] += 1
        if not counts:
            return None
        return max(counts.items(), key=lambda item: item[1])[0]

    @staticmethod
    def _reconstruct_sequence(
        events: list[NormalizedEvent],
        findings: list[DetectionFinding],
    ) -> list[str]:
        """Identify ordered candidate attack stages present in this correlated group."""
        stage_first_ts: dict[str, object] = {}

        def record(label: str, ts: object) -> None:
            if label not in stage_first_ts:
                stage_first_ts[label] = ts

        finding_rules = {f.rule_id: f for f in findings}
        for f in sorted(findings, key=lambda x: x.timestamp):
            if f.rule_id == "RULE-01":
                record("Repeated authentication failures", f.timestamp)
            elif f.rule_id == "RULE-02":
                record("Repeated authentication failures", f.timestamp)
            elif f.rule_id == "RULE-05":
                record("Suspicious web activity", f.timestamp)

        for ev in events:
            if ev.event_type == "auth_failure" and "RULE-01" in finding_rules:
                record("Repeated authentication failures", ev.timestamp)
            elif ev.event_type == "auth_success":
                record("Successful authentication", ev.timestamp)
            elif ev.event_type in {"sudo_command", "sudo_failure", "su_session", "account_modified"}:
                record("Privileged command execution", ev.timestamp)
            elif ev.event_type == "account_created":
                record("New account creation", ev.timestamp)
            elif ev.source == "apache_access" and ev.event_type == "http_error" and "RULE-05" in finding_rules:
                record("Suspicious web activity", ev.timestamp)

        ordered_stages = sorted(stage_first_ts.items(), key=lambda item: item[1])
        return [f"{idx}. {label}" for idx, (label, _) in enumerate(ordered_stages, start=1)]

    @staticmethod
    def _build_group_title(
        idx: int,
        primary_ip: Optional[str],
        usernames: list[str],
        sequence: list[str],
    ) -> str:
        target = primary_ip or (usernames[0] if usernames else "Local Host Activity")
        if sequence:
            lead = sequence[0].split(". ", 1)[-1]
            return f"Activity Group {idx}: {target} ({lead})"
        return f"Activity Group {idx}: {target}"
