"""Parser for Linux syslog (/var/log/syslog, /var/log/messages)."""

from __future__ import annotations

import re
from typing import Optional

from core.normalizer import validate_ip
from core.parsers.auth_parser import AuthLogParser
from core.parsers.base import BaseParser, parse_syslog_timestamp
from core.schema import NormalizedEvent

_SYSLOG_LINE_RE = re.compile(
    r"^(?P<timestamp>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|"
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?))\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<process>[A-Za-z0-9_.\-/]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)

_CRON_CMD_RE = re.compile(r"^\((?P<user>[^)]+)\)\s+CMD\s+\((?P<command>.+)\)$")
_SYSTEMD_UNIT_RE = re.compile(
    r"^(?P<verb>Started|Stopped|Starting|Stopping|Reloaded|Failed to start)\s+(?P<unit>.+)$"
)
_KERNEL_SRC_DST_RE = re.compile(r"\bSRC=(?P<src>\S+)(?:.*?\bDST=(?P<dst>\S+))?")
_EXPLICIT_IP_RE = re.compile(
    r"(?:\bfrom|\bclient|\brhost=|\bSRC=)\s*(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\b"
)
_USERADD_RE = re.compile(r"new user:\s*name=(?P<user>[^,\s]+)")
_AUTH_PROC_DELEGATE = {"sshd", "sudo", "su", "useradd", "adduser", "usermod", "userdel", "passwd"}


class SyslogParser(BaseParser):
    """Parses Linux syslog lines into NormalizedEvent records."""

    source_name = "syslog"

    def __init__(self, reference_year: Optional[int] = None) -> None:
        super().__init__(reference_year=reference_year)
        self._auth_helper = AuthLogParser(reference_year=reference_year)

    def parse_line(
        self, raw_line: str, evidence_id: str, line_number: int
    ) -> tuple[Optional[NormalizedEvent], Optional[str]]:
        match = _SYSLOG_LINE_RE.match(raw_line.strip())
        if not match:
            return None, "Line does not match syslog header format"

        timestamp = parse_syslog_timestamp(match.group("timestamp"), reference_year=self.reference_year)
        if timestamp is None:
            return None, f"Invalid or unparseable timestamp: '{match.group('timestamp')}'"

        host = match.group("host")
        process = match.group("process").split("/")[-1]
        proc_lower = process.lower()
        message = match.group("message").strip()

        # Delegate embedded auth/sudo/useradd records while preserving source="syslog"
        if proc_lower in _AUTH_PROC_DELEGATE:
            delegated, _ = self._auth_helper.parse_line(raw_line, evidence_id, line_number)
            if delegated is not None:
                delegated.source = self.source_name
                return delegated, None

        event_type = "system_event"
        source_ip: Optional[str] = None
        destination_ip: Optional[str] = None
        username: Optional[str] = None
        action = f"{proc_lower}_event"
        status = "info"
        severity = "info"
        details: dict[str, object] = {}

        if proc_lower == "cron" and (m := _CRON_CMD_RE.search(message)):
            event_type = "cron_job"
            username = m.group("user")
            action = "cron_exec"
            status = "info"
            severity = "info"
            details["command"] = m.group("command").strip()
        elif proc_lower == "systemd" and (m := _SYSTEMD_UNIT_RE.search(message)):
            verb = m.group("verb")
            event_type = "service_event"
            action = f"systemd_{verb.lower().replace(' ', '_')}"
            status = "failure" if "Failed" in verb else "info"
            severity = "medium" if "Failed" in verb else "info"
            details["unit"] = m.group("unit").strip()
        elif proc_lower == "kernel":
            event_type = "kernel_event"
            if m := _KERNEL_SRC_DST_RE.search(message):
                source_ip = validate_ip(m.group("src"))
                destination_ip = validate_ip(m.group("dst"))
            if "UFW BLOCK" in message or "IN=" in message:
                action = "firewall_packet_event"
                status = "blocked" if "BLOCK" in message else "info"
                severity = "low" if "BLOCK" in message else "info"
            elif "segfault" in message.lower() or "out of memory" in message.lower():
                action = "kernel_fault"
                status = "error"
                severity = "medium"
            else:
                action = "kernel_message"
            details["message"] = message
        elif m := _USERADD_RE.search(message):
            event_type = "account_created"
            username = m.group("user")
            action = "useradd"
            status = "success"
            severity = "medium"
        else:
            if ip_m := _EXPLICIT_IP_RE.search(message):
                source_ip = validate_ip(ip_m.group("ip"))
            if any(tok in message.lower() for tok in ("error", "failed", "denied", "critical")):
                status = "error"
                severity = "low"
            details["message"] = message

        return (
            NormalizedEvent(
                timestamp=timestamp,
                source=self.source_name,
                event_type=event_type,
                source_ip=source_ip,
                destination_ip=destination_ip,
                username=username,
                action=action,
                status=status,
                severity=severity,
                raw_log=raw_line,
                evidence_id=evidence_id,
                line_number=line_number,
                process=process,
                hostname=host,
                details=details,
            ),
            None,
        )
