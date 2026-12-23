"""Parser for Linux authentication logs (auth.log / secure)."""

from __future__ import annotations

import re
from typing import Optional

from core.normalizer import validate_ip
from core.parsers.base import BaseParser, parse_syslog_timestamp
from core.schema import NormalizedEvent

_SYSLOG_LINE_RE = re.compile(
    r"^(?P<timestamp>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|"
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?))\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<process>[A-Za-z0-9_.\-/]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)

_SSH_FAILED_RE = re.compile(
    r"Failed\s+(?P<method>\S+)\s+for\s+(?:(?P<invalid>invalid user)\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?"
)
_SSH_INVALID_USER_RE = re.compile(
    r"Invalid user\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?"
)
_SSH_ACCEPTED_RE = re.compile(
    r"Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?"
)
_SSH_TOO_MANY_RE = re.compile(
    r"(?:Disconnecting\s+(?:invalid|authenticating)\s+user|maximum authentication attempts exceeded for(?:\s+invalid user)?)\s+(?P<user>\S+)\s+(?:from\s+)?(?P<ip>\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)"
)
_PAM_AUTH_FAIL_RE = re.compile(
    r"pam_unix\([^)]+\):\s*authentication failure;.*?rhost=(?P<ip>\S*)(?:.*?user=(?P<user>\S+))?"
)
_PAM_SESSION_RE = re.compile(
    r"pam_unix\([^)]+\):\s*session\s+(?P<state>opened|closed)\s+for user\s+(?P<user>[^\s(]+)"
)
_SUDO_CMD_RE = re.compile(
    r"^(?P<user>[A-Za-z0-9_.\-]+)\s*:\s*(?:(?P<error>[^;]+)\s*;\s*)?TTY=(?P<tty>\S+)\s*;\s*PWD=(?P<pwd>[^;]+)\s*;\s*USER=(?P<target_user>\S+)\s*;\s*COMMAND=(?P<command>.+)$"
)
_SUDO_FAIL_RE = re.compile(
    r"^(?P<user>[A-Za-z0-9_.\-]+)\s*:\s*(?P<attempts>\d+)\s+incorrect password attempts.*USER=(?P<target_user>\S+)\s*;\s*COMMAND=(?P<command>.+)$"
)
_SU_SESSION_RE = re.compile(
    r"(?:Successful su for|session opened for user)\s+(?P<target_user>[^\s(]+)\s+by\s+(?P<user>[^\s(]+)"
)
_SU_FAILED_RE = re.compile(
    r"FAILED SU\s*\(to\s+(?P<target_user>[^)]+)\)\s+(?P<user>\S+)"
)
_USERADD_RE = re.compile(r"new user:\s*name=(?P<user>[^,\s]+)")
_USERMOD_GROUP_RE = re.compile(r"add\s+'(?P<user>[^']+)'\s+to(?:\s+shadow)?\s+group\s+'(?P<group>[^']+)'")
_USERDEL_RE = re.compile(r"delete user\s+'(?P<user>[^']+)'")
_PASSWD_RE = re.compile(r"password changed for\s+(?P<user>\S+)")
_GENERIC_FROM_IP_RE = re.compile(r"\bfrom\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\b")


class AuthLogParser(BaseParser):
    """Parses Linux auth.log and RHEL/CentOS secure log lines into NormalizedEvent."""

    source_name = "auth.log"

    def parse_line(
        self, raw_line: str, evidence_id: str, line_number: int
    ) -> tuple[Optional[NormalizedEvent], Optional[str]]:
        match = _SYSLOG_LINE_RE.match(raw_line.strip())
        if not match:
            return None, "Line does not match auth.log/syslog header format"

        timestamp = parse_syslog_timestamp(match.group("timestamp"), reference_year=self.reference_year)
        if timestamp is None:
            return None, f"Invalid or unparseable timestamp: '{match.group('timestamp')}'"

        host = match.group("host")
        process = match.group("process").split("/")[-1]
        message = match.group("message").strip()
        proc_lower = process.lower()

        event_type = "auth_event"
        source_ip: Optional[str] = None
        username: Optional[str] = None
        action = f"{proc_lower}_event"
        status = "info"
        severity = "info"
        details: dict[str, object] = {}

        if m := _SSH_FAILED_RE.search(message):
            event_type = "auth_failure"
            source_ip = validate_ip(m.group("ip"))
            username = m.group("user")
            action = f"ssh_failed_{m.group('method').lower()}"
            status = "failure"
            severity = "low"
            details["invalid_user"] = bool(m.group("invalid"))
            if m.group("port"):
                details["source_port"] = int(m.group("port"))
        elif m := _SSH_INVALID_USER_RE.search(message):
            event_type = "auth_failure"
            source_ip = validate_ip(m.group("ip"))
            username = m.group("user")
            action = "ssh_invalid_user"
            status = "failure"
            severity = "low"
            details["invalid_user"] = True
            if m.group("port"):
                details["source_port"] = int(m.group("port"))
        elif m := _SSH_ACCEPTED_RE.search(message):
            event_type = "auth_success"
            source_ip = validate_ip(m.group("ip"))
            username = m.group("user")
            action = f"ssh_accepted_{m.group('method').lower()}"
            status = "success"
            severity = "info"
            if m.group("port"):
                details["source_port"] = int(m.group("port"))
        elif m := _SSH_TOO_MANY_RE.search(message):
            event_type = "auth_failure"
            source_ip = validate_ip(m.group("ip"))
            username = m.group("user")
            action = "ssh_max_auth_attempts"
            status = "failure"
            severity = "medium"
        elif m := _PAM_AUTH_FAIL_RE.search(message):
            event_type = "auth_failure"
            source_ip = validate_ip(m.group("ip"))
            username = m.group("user")
            action = "pam_authentication_failure"
            status = "failure"
            severity = "low"
        elif proc_lower == "sudo" and (m := _SUDO_FAIL_RE.search(message)):
            event_type = "sudo_failure"
            username = m.group("user")
            action = "sudo_incorrect_password"
            status = "failure"
            severity = "medium"
            details["target_user"] = m.group("target_user")
            details["command"] = m.group("command").strip()
            details["attempts"] = int(m.group("attempts"))
        elif proc_lower == "sudo" and (m := _SUDO_CMD_RE.search(message)):
            cmd = m.group("command").strip()
            target_user = m.group("target_user")
            err = (m.group("error") or "").strip()
            username = m.group("user")
            details["target_user"] = target_user
            details["command"] = cmd
            details["tty"] = m.group("tty")
            details["pwd"] = m.group("pwd").strip()
            if err and ("NOT in sudoers" in err or "authentication failure" in err.lower()):
                event_type = "sudo_failure"
                action = "sudo_denied"
                status = "failure"
                severity = "high"
                details["sudo_error"] = err
            else:
                event_type = "sudo_command"
                action = f"sudo_exec_as_{target_user}"
                status = "success"
                severity = "low"
        elif proc_lower in {"useradd", "adduser"} and (m := _USERADD_RE.search(message)):
            event_type = "account_created"
            username = m.group("user")
            action = "useradd"
            status = "success"
            severity = "medium"
        elif proc_lower == "usermod" and (m := _USERMOD_GROUP_RE.search(message)):
            event_type = "account_modified"
            username = m.group("user")
            action = f"usermod_add_group_{m.group('group')}"
            status = "success"
            severity = "medium"
            details["group"] = m.group("group")
        elif proc_lower == "userdel" and (m := _USERDEL_RE.search(message)):
            event_type = "account_deleted"
            username = m.group("user")
            action = "userdel"
            status = "success"
            severity = "medium"
        elif proc_lower == "passwd" and (m := _PASSWD_RE.search(message)):
            event_type = "password_changed"
            username = m.group("user")
            action = "passwd_change"
            status = "success"
            severity = "medium"
        elif proc_lower == "su" and (m := _SU_FAILED_RE.search(message)):
            event_type = "privilege_escalation_failure"
            username = m.group("user")
            action = f"su_failed_to_{m.group('target_user')}"
            status = "failure"
            severity = "medium"
            details["target_user"] = m.group("target_user")
        elif proc_lower == "su" and (m := _SU_SESSION_RE.search(message)):
            event_type = "su_session"
            username = m.group("user")
            action = f"su_to_{m.group('target_user')}"
            status = "success"
            severity = "medium" if m.group("target_user") == "root" else "low"
            details["target_user"] = m.group("target_user")
        elif m := _PAM_SESSION_RE.search(message):
            state = m.group("state")
            event_type = f"session_{state}"
            username = m.group("user")
            action = f"pam_session_{state}"
            status = "info"
            severity = "info"
        else:
            if ip_m := _GENERIC_FROM_IP_RE.search(message):
                source_ip = validate_ip(ip_m.group("ip"))
            action = f"{proc_lower}_message"
            details["message"] = message

        return (
            NormalizedEvent(
                timestamp=timestamp,
                source=self.source_name,
                event_type=event_type,
                source_ip=source_ip,
                destination_ip=None,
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
