"""Tests for auth.log, syslog, and Apache access log parsers."""

from __future__ import annotations

from core.ingestion import EvidenceIngestor, RawUploadedInput
from core.parsers import ApacheAccessParser, AuthLogParser, SyslogParser


def _make_evidence(filename: str, text: str):
    ingestor = EvidenceIngestor()
    files, _ = ingestor.ingest_files([RawUploadedInput(filename=filename, content_bytes=text.encode("utf-8"))])
    return files[0]


def test_auth_parser_extracts_fields_without_inventing_missing() -> None:
    raw = "\n".join(
        [
            "Dec 23 09:05:10 web-01 sshd[1102]: Accepted publickey for alice from 10.0.14.22 port 51204 ssh2",
            "Dec 23 10:21:05 web-01 sshd[2101]: Failed password for invalid user ghost from 203.0.113.88 port 53210 ssh2",
            "Dec 23 10:23:02 web-01 sudo: deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash",
            "Dec 23 10:23:45 web-01 useradd[2150]: new user: name=svc_backup, UID=1005, GID=1005",
            "Dec 99 99:99:99 web-01 sshd[1]: bad timestamp",
            "not a valid syslog line",
        ]
    )
    evd = _make_evidence("auth.log", raw)
    parser = AuthLogParser(reference_year=2026)
    events, errors = parser.parse_evidence(evd)

    assert len(events) == 4
    assert len(errors) == 2

    e_login, e_fail, e_sudo, e_add = events
    assert e_login.event_type == "auth_success"
    assert e_login.username == "alice"
    assert e_login.source_ip == "10.0.14.22"
    assert e_login.destination_ip is None

    assert e_fail.event_type == "auth_failure"
    assert e_fail.username == "ghost"
    assert e_fail.source_ip == "203.0.113.88"

    assert e_sudo.event_type == "sudo_command"
    assert e_sudo.username == "deploy"
    assert e_sudo.source_ip is None  # Never fabricated for local sudo
    assert e_sudo.details["command"] == "/bin/bash"

    assert e_add.event_type == "account_created"
    assert e_add.username == "svc_backup"
    assert e_add.source_ip is None


def test_syslog_parser_handles_cron_systemd_kernel_and_errors() -> None:
    raw = "\n".join(
        [
            "Dec 23 09:00:01 web-01 CRON[1001]: (root) CMD (/usr/local/bin/health.sh)",
            "Dec 23 10:15:11 web-01 systemd[1]: Started Daily apt download activities.",
            "Dec 23 10:19:40 web-01 kernel: [14231.112004] [UFW BLOCK] IN=eth0 SRC=203.0.113.88 DST=10.0.14.10 PROTO=TCP",
            "MALFORMED SYSLOG",
        ]
    )
    evd = _make_evidence("syslog", raw)
    parser = SyslogParser(reference_year=2026)
    events, errors = parser.parse_evidence(evd)

    assert len(events) == 3
    assert len(errors) == 1
    assert events[0].event_type == "cron_job"
    assert events[0].username == "root"
    assert events[1].event_type == "service_event"
    assert events[2].event_type == "kernel_event"
    assert events[2].source_ip == "203.0.113.88"
    assert events[2].destination_ip == "10.0.14.10"


def test_apache_parser_handles_combined_and_malformed_lines() -> None:
    raw = "\n".join(
        [
            '192.0.2.15 - - [23/Dec/2026:09:02:10 +0000] "GET /index.html HTTP/1.1" 200 4120 "-" "Mozilla/5.0"',
            '198.51.100.99 - admin [23/Dec/2026:10:30:13 +0000] "GET /api/../../etc/passwd HTTP/1.1" 404 196 "-" "Nikto/2.1.6"',
            '999.999.999.999 - - [23/Dec/2026:10:30:13 +0000] "GET / HTTP/1.1" 200 10 "-" "curl"',
            '192.0.2.15 - - [99/Xyz/2026:10:30:13 +0000] "GET / HTTP/1.1" 200 10 "-" "curl"',
        ]
    )
    evd = _make_evidence("apache_access.log", raw)
    parser = ApacheAccessParser()
    events, errors = parser.parse_evidence(evd)

    assert len(events) == 2
    assert len(errors) == 2
    assert events[0].event_type == "http_request"
    assert events[0].username is None
    assert events[1].event_type == "http_error"
    assert events[1].username == "admin"
    assert events[1].details["http_status"] == 404
