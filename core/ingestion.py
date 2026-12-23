"""Evidence ingestion, format detection, hashing, and size-limit enforcement."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable

from core.normalizer import sanitize_filename
from core.schema import EvidenceFile

DEFAULT_MAX_FILE_BYTES = 25 * 1024 * 1024  # 25 MB per file
DEFAULT_MAX_TOTAL_BYTES = 100 * 1024 * 1024  # 100 MB per investigation

# Format signature patterns evaluated only as plain text regexes (never executed).
_APACHE_LINE_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"[A-Z]+\s+\S+[^"]*"\s+\d{3}\s+(?:\d+|-)'
)
_SYSLOG_PREFIX_RE = re.compile(
    r"^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+\S+\s+(?P<proc>[A-Za-z0-9_.\-/]+)(?:\[\d+\])?:"
)
_AUTH_PROCESSES = {
    "sshd",
    "sudo",
    "su",
    "useradd",
    "usermod",
    "userdel",
    "groupadd",
    "passwd",
    "chpasswd",
    "login",
    "systemd-logind",
    "polkitd",
    "unix_chkpwd",
}
_AUTH_KEYWORDS_RE = re.compile(
    r"\b(?:Failed password|Accepted password|Accepted publickey|Invalid user|"
    r"pam_unix|sudo:|COMMAND=|new user:|new group:|session opened for user|"
    r"authentication failure|Did not receive identification string)\b"
)


class IngestionError(ValueError):
    """Raised when an uploaded evidence file violates size or input constraints."""


@dataclass(frozen=True)
class RawUploadedInput:
    """Represents an untrusted uploaded file buffer before ingestion."""

    filename: str
    content_bytes: bytes


def detect_log_format(lines: Iterable[str], filename: str = "") -> str:
    """Detect whether log content is auth_log, syslog, apache_access, or unknown."""
    apache_hits = 0
    auth_hits = 0
    syslog_hits = 0
    sampled = 0

    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        sampled += 1
        if _APACHE_LINE_RE.match(line):
            apache_hits += 1
        else:
            match = _SYSLOG_PREFIX_RE.match(line)
            if match:
                proc = match.group("proc").split("/")[-1].lower()
                if proc in _AUTH_PROCESSES or _AUTH_KEYWORDS_RE.search(line):
                    auth_hits += 1
                else:
                    syslog_hits += 1
            elif _AUTH_KEYWORDS_RE.search(line):
                auth_hits += 1
        if sampled >= 50:
            break

    if sampled == 0:
        return "unknown"

    if apache_hits > 0 and apache_hits >= max(auth_hits, syslog_hits):
        return "apache_access"

    lower_name = filename.lower()
    if auth_hits > 0 and (auth_hits >= syslog_hits or "auth" in lower_name or "secure" in lower_name):
        return "auth_log"

    if syslog_hits > 0:
        if "auth" in lower_name or "secure" in lower_name:
            return "auth_log"
        return "syslog"

    if "access" in lower_name or "apache" in lower_name or "httpd" in lower_name:
        return "apache_access"
    if "auth" in lower_name or "secure" in lower_name:
        return "auth_log"
    if "syslog" in lower_name or "messages" in lower_name:
        return "syslog"

    return "unknown"


class EvidenceIngestor:
    """Ingests untrusted uploaded log files while preserving integrity and calculating SHA-256."""

    def __init__(
        self,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    ) -> None:
        self.max_file_bytes = max_file_bytes
        self.max_total_bytes = max_total_bytes

    def ingest_files(self, inputs: Iterable[RawUploadedInput]) -> tuple[list[EvidenceFile], list[str]]:
        """Ingest uploaded files, returning EvidenceFile records and non-fatal warnings."""
        evidence_files: list[EvidenceFile] = []
        warnings: list[str] = []
        total_bytes = 0

        for idx, item in enumerate(inputs, start=1):
            size_bytes = len(item.content_bytes)
            safe_name = sanitize_filename(item.filename)

            if size_bytes == 0:
                warnings.append(f"Skipped empty file '{safe_name}'.")
                continue

            if size_bytes > self.max_file_bytes:
                raise IngestionError(
                    f"File '{safe_name}' ({size_bytes:,} bytes) exceeds per-file limit of {self.max_file_bytes:,} bytes."
                )

            total_bytes += size_bytes
            if total_bytes > self.max_total_bytes:
                raise IngestionError(
                    f"Total uploaded evidence ({total_bytes:,} bytes) exceeds investigation limit of {self.max_total_bytes:,} bytes."
                )

            sha256_hash = hashlib.sha256(item.content_bytes).hexdigest()

            encoding_warnings = False
            try:
                raw_text = item.content_bytes.decode("utf-8")
            except UnicodeDecodeError:
                raw_text = item.content_bytes.decode("utf-8", errors="replace")
                encoding_warnings = True
                warnings.append(
                    f"File '{safe_name}' contained non-UTF-8 bytes; undecodable characters were replaced safely."
                )

            # Reject obvious binary executables disguised as logs
            if "\x00" in raw_text:
                warnings.append(
                    f"File '{safe_name}' contains NUL bytes (binary content); lines will be treated as untrusted text and may fail parsing."
                )

            raw_lines = tuple(raw_text.splitlines())
            detected_format = detect_log_format(raw_lines, filename=safe_name)

            evidence_files.append(
                EvidenceFile(
                    evidence_id=f"EVD-{idx:03d}",
                    filename=safe_name,
                    original_filename=item.filename,
                    sha256=sha256_hash,
                    size_bytes=size_bytes,
                    detected_format=detected_format,
                    ingested_at=datetime.now(timezone.utc),
                    raw_content=raw_text,
                    raw_lines=raw_lines,
                    line_count=len(raw_lines),
                    encoding_warnings=encoding_warnings,
                )
            )

        return evidence_files, warnings
