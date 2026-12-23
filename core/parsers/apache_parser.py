"""Parser for Apache HTTP access logs (Common & Combined Log Formats)."""

from __future__ import annotations

import re
from typing import Optional

from core.normalizer import normalize_username, validate_ip
from core.parsers.base import BaseParser, parse_apache_timestamp
from core.schema import NormalizedEvent

_APACHE_ACCESS_RE = re.compile(
    r'^(?P<ip>\S+)\s+(?P<ident>\S+)\s+(?P<authuser>\S+)\s+'
    r'\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+'
    r'(?P<status>\d{3})\s+'
    r'(?P<bytes>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'
    r'(?:\s+.*)?$'
)

_HTTP_REQ_RE = re.compile(r"^(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+(?P<proto>HTTP/\S+))?$")


class ApacheAccessParser(BaseParser):
    """Parses Apache Combined and Common access logs into NormalizedEvent records."""

    source_name = "apache_access"

    def parse_line(
        self, raw_line: str, evidence_id: str, line_number: int
    ) -> tuple[Optional[NormalizedEvent], Optional[str]]:
        match = _APACHE_ACCESS_RE.match(raw_line.strip())
        if not match:
            return None, "Line does not match Apache Common/Combined access log format"

        timestamp = parse_apache_timestamp(match.group("timestamp"))
        if timestamp is None:
            return None, f"Invalid or unparseable Apache timestamp: '{match.group('timestamp')}'"

        raw_ip = match.group("ip")
        source_ip = validate_ip(raw_ip)
        if source_ip is None and raw_ip != "-":
            return None, f"Invalid client IP address in Apache log: '{raw_ip}'"

        status_code = int(match.group("status"))
        request_str = match.group("request")
        req_match = _HTTP_REQ_RE.match(request_str.strip())

        if req_match:
            method = req_match.group("method")
            path = req_match.group("path")
            proto = req_match.group("proto")
            action = f"{method} {path}"
        else:
            method = None
            path = request_str
            proto = None
            action = f"MALFORMED_REQUEST {request_str[:64]}"

        username = normalize_username(match.group("authuser"))
        bytes_raw = match.group("bytes")
        response_bytes = int(bytes_raw) if bytes_raw.isdigit() else None

        if status_code >= 500:
            event_type = "http_error"
            severity = "medium"
        elif status_code >= 400:
            event_type = "http_error"
            severity = "low"
        else:
            event_type = "http_request"
            severity = "info"

        details: dict[str, object] = {
            "http_status": status_code,
            "http_method": method,
            "http_path": path,
            "http_protocol": proto,
            "response_bytes": response_bytes,
            "referer": match.group("referer") if match.group("referer") not in {None, "-"} else None,
            "user_agent": match.group("user_agent") if match.group("user_agent") not in {None, "-"} else None,
        }

        return (
            NormalizedEvent(
                timestamp=timestamp,
                source=self.source_name,
                event_type=event_type,
                source_ip=source_ip,
                destination_ip=None,
                username=username,
                action=action,
                status=str(status_code),
                severity=severity,
                raw_log=raw_line,
                evidence_id=evidence_id,
                line_number=line_number,
                process="httpd",
                hostname=None,
                details=details,
            ),
            None,
        )
