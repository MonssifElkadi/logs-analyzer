"""Transparent rule-based detection engine implementing DFIR Rules 1 through 6."""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import timedelta
from typing import Optional

from core.detection.config import DetectionConfig
from core.schema import DetectionFinding, NormalizedEvent

_SENSITIVE_SUDO_CMD_RE = re.compile(
    r"(?:^|/|\s)(?:bash|sh|zsh|dash|su|visudo|passwd|useradd|adduser|usermod|userdel|"
    r"chmod|chown|iptables|ufw|nc|ncat|netcat|curl|wget|python3?|perl|ruby|php|"
    r"crontab|systemctl|service|tcpdump|ssh-keygen)(?:\s|$)|"
    r"/etc/shadow|/etc/sudoers|/etc/passwd|/root/",
    re.IGNORECASE,
)

_PRIVILEGED_GROUPS = {"sudo", "wheel", "admin", "adm", "root", "docker", "shadow"}

_WEB_PATTERN_RULES: list[tuple[str, re.Pattern[str], str]] = [
    ("Path traversal probe", re.compile(r"(?:\.\./|\.\.\\|%2e%2e)", re.IGNORECASE), "high"),
    (
        "SQL injection indicator",
        re.compile(r"(?:union\s+select|'\s*or\s+1=1|information_schema|sleep\(|benchmark\()", re.IGNORECASE),
        "high",
    ),
    (
        "System file or RCE probe",
        re.compile(r"(?:/etc/passwd|/etc/shadow|cmd=|exec=|;\s*cat\b|\|\s*id\b|eval\(|<script)", re.IGNORECASE),
        "high",
    ),
    (
        "Sensitive config or admin endpoint probe",
        re.compile(r"(?:/\.env|/\.git|/wp-login\.php|/xmlrpc\.php|/phpmyadmin|/shell\.php|/webshell|/admin\b|/manager/html)", re.IGNORECASE),
        "medium",
    ),
]

_SCANNER_UA_RE = re.compile(
    r"(?:sqlmap|nikto|gobuster|dirb|dirbuster|wfuzz|hydra|nmap|masscan|nuclei|ffuf|zgrab)",
    re.IGNORECASE,
)

_SENSITIVE_ACCESS_TARGET_RE = re.compile(
    r"(?:/admin|/login|/auth|/dashboard|/upload|/shell|/api/|/manager|/console)",
    re.IGNORECASE,
)


def _unique_ordered(values: list[str]) -> list[str]:
    return list(dict.fromkeys(v for v in values if v))


class DetectionEngine:
    """Executes deterministic, explainable DFIR detection rules on normalized events."""

    def __init__(self, config: Optional[DetectionConfig] = None) -> None:
        self.config = config or DetectionConfig()

    def run(self, events: list[NormalizedEvent]) -> list[DetectionFinding]:
        """Run all 6 detection rules over chronologically sorted NormalizedEvent records."""
        if not events:
            return []

        ordered = sorted(events, key=lambda e: (e.timestamp, e.event_id))
        findings: list[DetectionFinding] = []
        counter = 1

        def next_id() -> str:
            nonlocal counter
            val = f"DET-{counter:04d}"
            counter += 1
            return val

        for candidate in (
            self._rule1_repeated_auth_failures(ordered)
            + self._rule2_success_after_failures(ordered)
            + self._rule3_privilege_escalation(ordered)
            + self._rule4_account_creation(ordered)
            + self._rule5_suspicious_web_activity(ordered)
            + self._rule6_cross_source_correlation(ordered)
        ):
            candidate.detection_id = next_id()
            findings.append(candidate)

        findings.sort(key=lambda f: (f.timestamp, f.detection_id))
        return findings

    def _rule1_repeated_auth_failures(self, events: list[NormalizedEvent]) -> list[DetectionFinding]:
        findings: list[DetectionFinding] = []
        by_ip: dict[str, list[NormalizedEvent]] = defaultdict(list)
        for ev in events:
            if ev.event_type == "auth_failure" and ev.source_ip:
                by_ip[ev.source_ip].append(ev)

        window = timedelta(minutes=self.config.failure_window_minutes)
        threshold = self.config.failure_threshold

        for ip, ip_events in by_ip.items():
            idx = 0
            n = len(ip_events)
            while idx < n:
                start_ts = ip_events[idx].timestamp
                end_idx = idx
                while end_idx < n and (ip_events[end_idx].timestamp - start_ts) <= window:
                    end_idx += 1

                cluster = ip_events[idx:end_idx]
                if len(cluster) >= threshold:
                    usernames = _unique_ordered([e.username for e in cluster if e.username])
                    evidence_ids = _unique_ordered([e.evidence_id for e in cluster])
                    event_ids = [e.event_id for e in cluster]
                    severity = "high" if len(cluster) >= max(threshold * 2, 10) else "medium"
                    confidence = "High" if len(cluster) >= threshold * 2 else "Medium"
                    user_summary = ", ".join(usernames[:5]) if usernames else "unidentified users"
                    if len(usernames) > 5:
                        user_summary += f" (+{len(usernames) - 5} more)"

                    findings.append(
                        DetectionFinding(
                            detection_id="",
                            rule_id="RULE-01",
                            detection_name="Repeated Authentication Failures",
                            severity=severity,
                            timestamp=cluster[0].timestamp,
                            end_timestamp=cluster[-1].timestamp,
                            related_ip=ip,
                            related_username=usernames[0] if len(usernames) == 1 else None,
                            explanation=(
                                f"Observed {len(cluster)} failed authentication events from IP {ip} "
                                f"within {self.config.failure_window_minutes} minutes "
                                f"(threshold: {threshold}). Targeted accounts: {user_summary}."
                            ),
                            supporting_evidence_ids=evidence_ids,
                            supporting_event_ids=event_ids,
                            correlated_event_count=len(cluster),
                            confidence_level=confidence,
                            category="Credential Access",
                            observations=[
                                f"{len(cluster)} authentication failures originated from {ip} between {cluster[0].timestamp.isoformat()} and {cluster[-1].timestamp.isoformat()}.",
                                f"Targeted usernames observed: {user_summary}.",
                            ],
                            hypotheses=[
                                "Pattern is consistent with automated password guessing, brute-force, or credential stuffing.",
                                "Authentication failures alone do not confirm unauthorized access.",
                            ],
                        )
                    )
                    idx = end_idx
                else:
                    idx += 1

        return findings

    def _rule2_success_after_failures(self, events: list[NormalizedEvent]) -> list[DetectionFinding]:
        findings: list[DetectionFinding] = []
        window = timedelta(minutes=self.config.brute_success_window_minutes)
        min_failures = self.config.brute_success_prior_failures

        failures_by_pair: dict[tuple[str, str], list[NormalizedEvent]] = defaultdict(list)
        for ev in events:
            if ev.event_type == "auth_failure" and ev.source_ip and ev.username:
                failures_by_pair[(ev.source_ip, ev.username)].append(ev)
            elif ev.event_type == "auth_success" and ev.source_ip and ev.username:
                prior = [
                    f
                    for f in failures_by_pair.get((ev.source_ip, ev.username), [])
                    if timedelta(0) <= (ev.timestamp - f.timestamp) <= window
                ]
                if len(prior) >= min_failures:
                    cluster = prior + [ev]
                    evidence_ids = _unique_ordered([e.evidence_id for e in cluster])
                    event_ids = [e.event_id for e in cluster]
                    severity = "critical" if ev.username == "root" or len(prior) >= 10 else "high"
                    findings.append(
                        DetectionFinding(
                            detection_id="",
                            rule_id="RULE-02",
                            detection_name="Successful Login After Repeated Failures",
                            severity=severity,
                            timestamp=prior[0].timestamp,
                            end_timestamp=ev.timestamp,
                            related_ip=ev.source_ip,
                            related_username=ev.username,
                            explanation=(
                                f"Account '{ev.username}' authenticated successfully ({ev.action}) from IP {ev.source_ip} "
                                f"after {len(prior)} failed attempts within {self.config.brute_success_window_minutes} minutes "
                                f"(threshold: {min_failures} prior failures)."
                            ),
                            supporting_evidence_ids=evidence_ids,
                            supporting_event_ids=event_ids,
                            correlated_event_count=len(cluster),
                            confidence_level="High",
                            category="Initial Access",
                            observations=[
                                f"{len(prior)} failed login attempts for '{ev.username}' from {ev.source_ip} preceded a successful login at {ev.timestamp.isoformat()}.",
                            ],
                            hypotheses=[
                                f"Possible credential compromise for account '{ev.username}' from {ev.source_ip}.",
                                "Alternative benign hypothesis: authorized user mistyped credentials repeatedly before succeeding; inspect post-login commands and source ownership.",
                            ],
                        )
                    )
                    # Reset tracked failures for this pair after matching success
                    failures_by_pair[(ev.source_ip, ev.username)] = []

        return findings

    def _rule3_privilege_escalation(self, events: list[NormalizedEvent]) -> list[DetectionFinding]:
        findings: list[DetectionFinding] = []
        for ev in events:
            if ev.event_type == "sudo_failure":
                cmd = str(ev.details.get("command") or "")
                findings.append(
                    DetectionFinding(
                        detection_id="",
                        rule_id="RULE-03",
                        detection_name="Privilege Escalation Failure (sudo)",
                        severity="high",
                        timestamp=ev.timestamp,
                        end_timestamp=ev.timestamp,
                        related_ip=ev.source_ip,
                        related_username=ev.username,
                        explanation=(
                            f"User '{ev.username or 'unknown'}' triggered a failed or unauthorized sudo attempt "
                            f"({ev.action}){f' for command: {cmd}' if cmd else ''}."
                        ),
                        supporting_evidence_ids=[ev.evidence_id],
                        supporting_event_ids=[ev.event_id],
                        correlated_event_count=1,
                        confidence_level="High",
                        category="Privilege Escalation",
                        observations=[
                            f"Failed/denied sudo execution recorded for '{ev.username or 'unknown'}' at {ev.timestamp.isoformat()}.",
                        ],
                        hypotheses=[
                            "May indicate an unauthorized actor testing sudo privileges or a misconfigured administrative task.",
                        ],
                    )
                )
            elif ev.event_type == "sudo_command":
                cmd = str(ev.details.get("command") or "")
                target_user = str(ev.details.get("target_user") or "root")
                is_sensitive = bool(_SENSITIVE_SUDO_CMD_RE.search(cmd))
                if is_sensitive or target_user == "root":
                    severity = "high" if is_sensitive else "medium"
                    confidence = "High" if is_sensitive else "Medium"
                    findings.append(
                        DetectionFinding(
                            detection_id="",
                            rule_id="RULE-03",
                            detection_name="Privileged Command Execution via sudo",
                            severity=severity,
                            timestamp=ev.timestamp,
                            end_timestamp=ev.timestamp,
                            related_ip=ev.source_ip,
                            related_username=ev.username,
                            explanation=(
                                f"User '{ev.username or 'unknown'}' executed privileged command as '{target_user}': "
                                f"`{cmd}`."
                            ),
                            supporting_evidence_ids=[ev.evidence_id],
                            supporting_event_ids=[ev.event_id],
                            correlated_event_count=1,
                            confidence_level=confidence,
                            category="Privilege Escalation",
                            observations=[
                                f"sudo executed '{cmd}' as {target_user} on behalf of '{ev.username or 'unknown'}'.",
                            ],
                            hypotheses=[
                                "High-risk command pattern observed; verify whether this execution aligns with authorized administrative activity."
                                if is_sensitive
                                else "Standard root-level sudo execution; correlate with prior login events to assess authorization.",
                            ],
                        )
                    )
            elif ev.event_type == "su_session":
                target_user = str(ev.details.get("target_user") or "")
                if target_user == "root":
                    findings.append(
                        DetectionFinding(
                            detection_id="",
                            rule_id="RULE-03",
                            detection_name="Interactive Privilege Switch to root (su)",
                            severity="medium",
                            timestamp=ev.timestamp,
                            end_timestamp=ev.timestamp,
                            related_ip=ev.source_ip,
                            related_username=ev.username,
                            explanation=(
                                f"User '{ev.username or 'unknown'}' switched user context to 'root' via su."
                            ),
                            supporting_evidence_ids=[ev.evidence_id],
                            supporting_event_ids=[ev.event_id],
                            correlated_event_count=1,
                            confidence_level="Medium",
                            category="Privilege Escalation",
                            observations=[
                                f"su session to root opened by '{ev.username or 'unknown'}' at {ev.timestamp.isoformat()}.",
                            ],
                            hypotheses=[
                                "Interactive root switch may indicate administrative maintenance or post-exploitation escalation.",
                            ],
                        )
                    )
            elif ev.event_type == "account_modified":
                group = str(ev.details.get("group") or "").lower()
                if group in _PRIVILEGED_GROUPS:
                    findings.append(
                        DetectionFinding(
                            detection_id="",
                            rule_id="RULE-03",
                            detection_name="Account Added to Privileged Group",
                            severity="high",
                            timestamp=ev.timestamp,
                            end_timestamp=ev.timestamp,
                            related_ip=ev.source_ip,
                            related_username=ev.username,
                            explanation=(
                                f"Account '{ev.username or 'unknown'}' was added to privileged group '{group}'."
                            ),
                            supporting_evidence_ids=[ev.evidence_id],
                            supporting_event_ids=[ev.event_id],
                            correlated_event_count=1,
                            confidence_level="High",
                            category="Privilege Escalation / Persistence",
                            observations=[
                                f"Group membership change added '{ev.username}' to '{group}'.",
                            ],
                            hypotheses=[
                                "Adding an account to a privileged group grants elevated system access and is a common persistence step.",
                            ],
                        )
                    )

        return findings

    def _rule4_account_creation(self, events: list[NormalizedEvent]) -> list[DetectionFinding]:
        findings: list[DetectionFinding] = []
        lookback = timedelta(minutes=self.config.account_creation_lookback_minutes)

        for idx, ev in enumerate(events):
            if ev.event_type != "account_created":
                continue

            preceding_related: list[NormalizedEvent] = []
            for prev in reversed(events[:idx]):
                if (ev.timestamp - prev.timestamp) > lookback:
                    break
                if prev.event_type in {"auth_success", "sudo_command", "su_session"}:
                    preceding_related.append(prev)
            preceding_related.reverse()

            related_events = preceding_related + [ev]
            evidence_ids = _unique_ordered([e.evidence_id for e in related_events])
            event_ids = [e.event_id for e in related_events]

            inferred_ip = next((e.source_ip for e in reversed(preceding_related) if e.source_ip), None)
            actor_users = _unique_ordered([e.username for e in preceding_related if e.username])

            if preceding_related:
                severity = "high"
                confidence = "High"
                actor_desc = ", ".join(actor_users) if actor_users else "an active session"
                ip_desc = f" from IP {inferred_ip}" if inferred_ip else ""
                explanation = (
                    f"New local account '{ev.username or 'unknown'}' was created at {ev.timestamp.isoformat()}, "
                    f"preceded within {self.config.account_creation_lookback_minutes} minutes by {len(preceding_related)} "
                    f"authentication/privilege event(s) involving {actor_desc}{ip_desc}."
                )
            else:
                severity = "medium"
                confidence = "Medium"
                explanation = (
                    f"New local account '{ev.username or 'unknown'}' was created at {ev.timestamp.isoformat()}. "
                    f"No preceding authentication or sudo event was found in the {self.config.account_creation_lookback_minutes}-minute lookback window."
                )

            findings.append(
                DetectionFinding(
                    detection_id="",
                    rule_id="RULE-04",
                    detection_name="New User Account Creation",
                    severity=severity,
                    timestamp=ev.timestamp,
                    end_timestamp=ev.timestamp,
                    related_ip=inferred_ip,
                    related_username=ev.username,
                    explanation=explanation,
                    supporting_evidence_ids=evidence_ids,
                    supporting_event_ids=event_ids,
                    correlated_event_count=len(related_events),
                    confidence_level=confidence,
                    category="Persistence",
                    observations=[
                        f"Account creation recorded for '{ev.username or 'unknown'}' in {ev.source} ({ev.evidence_id}:L{ev.line_number}).",
                        f"Preceding auth/privilege events in lookback window: {len(preceding_related)}.",
                    ],
                    hypotheses=[
                        "Account creation following external authentication or sudo activity may indicate persistence establishment.",
                        "Verify against change-management or provisioning records before concluding unauthorized persistence.",
                    ],
                )
            )

        return findings

    def _rule5_suspicious_web_activity(self, events: list[NormalizedEvent]) -> list[DetectionFinding]:
        findings: list[DetectionFinding] = []
        web_events = [e for e in events if e.source == "apache_access" and e.source_ip]
        if not web_events:
            return findings

        window = timedelta(minutes=self.config.http_window_minutes)
        by_ip: dict[str, list[NormalizedEvent]] = defaultdict(list)
        for ev in web_events:
            if ev.source_ip:
                by_ip[ev.source_ip].append(ev)

        for ip, ip_events in by_ip.items():
            # 5A: Excessive HTTP 404 bursts
            not_found_events = [e for e in ip_events if e.details.get("http_status") == 404]
            idx = 0
            while idx < len(not_found_events):
                start_ts = not_found_events[idx].timestamp
                end_idx = idx
                while end_idx < len(not_found_events) and (not_found_events[end_idx].timestamp - start_ts) <= window:
                    end_idx += 1
                cluster = not_found_events[idx:end_idx]
                if len(cluster) >= self.config.http_404_threshold:
                    sample_paths = _unique_ordered(
                        [str(e.details.get("http_path") or "") for e in cluster]
                    )[:6]
                    severity = "high" if len(cluster) >= self.config.http_404_threshold * 2 else "medium"
                    findings.append(
                        DetectionFinding(
                            detection_id="",
                            rule_id="RULE-05",
                            detection_name="Excessive HTTP 404 Responses (Web Enumeration)",
                            severity=severity,
                            timestamp=cluster[0].timestamp,
                            end_timestamp=cluster[-1].timestamp,
                            related_ip=ip,
                            related_username=None,
                            explanation=(
                                f"IP {ip} generated {len(cluster)} HTTP 404 responses within "
                                f"{self.config.http_window_minutes} minutes (threshold: {self.config.http_404_threshold}). "
                                f"Sample paths: {', '.join(sample_paths)}."
                            ),
                            supporting_evidence_ids=_unique_ordered([e.evidence_id for e in cluster]),
                            supporting_event_ids=[e.event_id for e in cluster],
                            correlated_event_count=len(cluster),
                            confidence_level="High",
                            category="Reconnaissance",
                            observations=[
                                f"{len(cluster)} HTTP 404 responses observed for {ip}.",
                            ],
                            hypotheses=[
                                "Consistent with directory/file brute-forcing or automated vulnerability scanning.",
                            ],
                        )
                    )
                    idx = end_idx
                else:
                    idx += 1

            # 5B: Unusual/malicious request patterns & scanner user-agents
            pattern_hits: list[NormalizedEvent] = []
            matched_labels: list[str] = []
            highest_pattern_sev = "medium"
            for ev in ip_events:
                path = str(ev.details.get("http_path") or "")
                ua = str(ev.details.get("user_agent") or "")
                hit = False
                for label, pattern, sev in _WEB_PATTERN_RULES:
                    if pattern.search(path):
                        matched_labels.append(label)
                        hit = True
                        if sev == "high":
                            highest_pattern_sev = "high"
                if ua and _SCANNER_UA_RE.search(ua):
                    matched_labels.append("Known scanning tool User-Agent")
                    hit = True
                    highest_pattern_sev = "high"
                if hit:
                    pattern_hits.append(ev)

            if pattern_hits:
                labels = _unique_ordered(matched_labels)
                findings.append(
                    DetectionFinding(
                        detection_id="",
                        rule_id="RULE-05",
                        detection_name="Suspicious Web Request Pattern",
                        severity=highest_pattern_sev,
                        timestamp=pattern_hits[0].timestamp,
                        end_timestamp=pattern_hits[-1].timestamp,
                        related_ip=ip,
                        related_username=None,
                        explanation=(
                            f"IP {ip} issued {len(pattern_hits)} HTTP request(s) matching suspicious patterns: "
                            f"{', '.join(labels)}."
                        ),
                        supporting_evidence_ids=_unique_ordered([e.evidence_id for e in pattern_hits]),
                        supporting_event_ids=[e.event_id for e in pattern_hits],
                        correlated_event_count=len(pattern_hits),
                        confidence_level="High",
                        category="Initial Access / Exploitation Probe",
                        observations=[
                            f"Matched indicators ({', '.join(labels)}) across {len(pattern_hits)} Apache request(s) from {ip}.",
                        ],
                        hypotheses=[
                            "Indicates web application probing or exploitation attempts; inspect HTTP status codes and server responses to verify impact.",
                        ],
                    )
                )

            # 5C: Suspicious access sequence (404 probing followed by 200/302 on sensitive endpoint or POST)
            seq_threshold = max(3, self.config.http_404_threshold // 2)
            for idx, ev in enumerate(ip_events):
                status_code = int(ev.details.get("http_status") or 0)
                path = str(ev.details.get("http_path") or "")
                method = str(ev.details.get("http_method") or "")
                is_sensitive_success = status_code in {200, 201, 302} and (
                    bool(_SENSITIVE_ACCESS_TARGET_RE.search(path)) or method == "POST"
                )
                if not is_sensitive_success:
                    continue
                prior_404s = [
                    p
                    for p in ip_events[:idx]
                    if p.details.get("http_status") == 404
                    and timedelta(0) <= (ev.timestamp - p.timestamp) <= window
                ]
                if len(prior_404s) >= seq_threshold:
                    seq_events = prior_404s + [ev]
                    findings.append(
                        DetectionFinding(
                            detection_id="",
                            rule_id="RULE-05",
                            detection_name="Suspicious Web Access Sequence (404 Probing Followed by Access)",
                            severity="high",
                            timestamp=prior_404s[0].timestamp,
                            end_timestamp=ev.timestamp,
                            related_ip=ip,
                            related_username=None,
                            explanation=(
                                f"IP {ip} generated {len(prior_404s)} HTTP 404 responses followed by HTTP {status_code} "
                                f"on '{ev.action}' within {self.config.http_window_minutes} minutes."
                            ),
                            supporting_evidence_ids=_unique_ordered([e.evidence_id for e in seq_events]),
                            supporting_event_ids=[e.event_id for e in seq_events],
                            correlated_event_count=len(seq_events),
                            confidence_level="Medium",
                            category="Reconnaissance / Initial Access",
                            observations=[
                                f"Reconnaissance-like 404 burst ({len(prior_404s)} hits) preceded HTTP {status_code} on {ev.action}.",
                            ],
                            hypotheses=[
                                "Probing may have discovered a valid administrative, login, or API endpoint.",
                            ],
                        )
                    )
                    break

        return findings

    def _rule6_cross_source_correlation(self, events: list[NormalizedEvent]) -> list[DetectionFinding]:
        findings: list[DetectionFinding] = []
        window = timedelta(minutes=self.config.cross_source_window_minutes)

        # 6A: Cross-source IP correlation
        by_ip: dict[str, list[NormalizedEvent]] = defaultdict(list)
        for ev in events:
            if ev.source_ip:
                by_ip[ev.source_ip].append(ev)

        for ip, ip_events in by_ip.items():
            sources = _unique_ordered([e.source for e in ip_events])
            if len(sources) < 2:
                continue
            # Sliding cluster where >=2 distinct sources appear within cross_source_window_minutes
            idx = 0
            while idx < len(ip_events):
                start_ts = ip_events[idx].timestamp
                end_idx = idx
                while end_idx < len(ip_events) and (ip_events[end_idx].timestamp - start_ts) <= window:
                    end_idx += 1
                cluster = ip_events[idx:end_idx]
                cluster_sources = _unique_ordered([e.source for e in cluster])
                if len(cluster_sources) >= 2:
                    has_suspicious = any(
                        e.event_type in {"auth_failure", "auth_success", "http_error", "sudo_failure"}
                        or e.severity in {"medium", "high", "critical"}
                        for e in cluster
                    )
                    if has_suspicious:
                        usernames = _unique_ordered([e.username for e in cluster if e.username])
                        findings.append(
                            DetectionFinding(
                                detection_id="",
                                rule_id="RULE-06",
                                detection_name="Cross-Source IP Activity Correlation",
                                severity="high" if any(e.event_type == "auth_success" for e in cluster) else "medium",
                                timestamp=cluster[0].timestamp,
                                end_timestamp=cluster[-1].timestamp,
                                related_ip=ip,
                                related_username=usernames[0] if len(usernames) == 1 else None,
                                explanation=(
                                    f"IP {ip} appeared across {len(cluster_sources)} log sources ({', '.join(cluster_sources)}) "
                                    f"within {self.config.cross_source_window_minutes} minutes across {len(cluster)} events."
                                ),
                                supporting_evidence_ids=_unique_ordered([e.evidence_id for e in cluster]),
                                supporting_event_ids=[e.event_id for e in cluster],
                                correlated_event_count=len(cluster),
                                confidence_level="High",
                                category="Cross-Source Correlation",
                                observations=[
                                    f"Shared IP {ip} observed in {', '.join(cluster_sources)} between {cluster[0].timestamp.isoformat()} and {cluster[-1].timestamp.isoformat()}.",
                                ],
                                hypotheses=[
                                    "Activity from the same external IP across web, authentication, or system logs may represent multi-vector reconnaissance or lateral progression.",
                                ],
                            )
                        )
                        idx = end_idx
                        continue
                idx += 1

        # 6B: Cross-source Username correlation
        by_user: dict[str, list[NormalizedEvent]] = defaultdict(list)
        for ev in events:
            if ev.username:
                by_user[ev.username].append(ev)

        for user, user_events in by_user.items():
            sources = _unique_ordered([e.source for e in user_events])
            if len(sources) < 2:
                continue
            idx = 0
            while idx < len(user_events):
                start_ts = user_events[idx].timestamp
                end_idx = idx
                while end_idx < len(user_events) and (user_events[end_idx].timestamp - start_ts) <= window:
                    end_idx += 1
                cluster = user_events[idx:end_idx]
                cluster_sources = _unique_ordered([e.source for e in cluster])
                if len(cluster_sources) >= 2:
                    has_significant = any(
                        e.event_type
                        in {
                            "auth_success",
                            "auth_failure",
                            "sudo_command",
                            "sudo_failure",
                            "account_created",
                            "account_modified",
                            "cron_job",
                        }
                        for e in cluster
                    )
                    if has_significant:
                        ips = _unique_ordered([e.source_ip for e in cluster if e.source_ip])
                        findings.append(
                            DetectionFinding(
                                detection_id="",
                                rule_id="RULE-06",
                                detection_name="Cross-Source Account Activity Correlation",
                                severity="medium" if "account_created" not in {e.event_type for e in cluster} else "high",
                                timestamp=cluster[0].timestamp,
                                end_timestamp=cluster[-1].timestamp,
                                related_ip=ips[0] if len(ips) == 1 else None,
                                related_username=user,
                                explanation=(
                                    f"Account '{user}' appeared across {len(cluster_sources)} log sources "
                                    f"({', '.join(cluster_sources)}) within {self.config.cross_source_window_minutes} minutes "
                                    f"({len(cluster)} events)."
                                ),
                                supporting_evidence_ids=_unique_ordered([e.evidence_id for e in cluster]),
                                supporting_event_ids=[e.event_id for e in cluster],
                                correlated_event_count=len(cluster),
                                confidence_level="Medium",
                                category="Cross-Source Correlation",
                                observations=[
                                    f"Username '{user}' recorded across {', '.join(cluster_sources)}.",
                                ],
                                hypotheses=[
                                    "May reflect post-authentication host activity across services or concurrent automated jobs under the same account.",
                                ],
                            )
                        )
                        idx = end_idx
                        continue
                idx += 1

        return findings
