"""Log parser registry and factory helpers."""

from core.parsers.apache_parser import ApacheAccessParser
from core.parsers.auth_parser import AuthLogParser
from core.parsers.base import BaseParser
from core.parsers.syslog_parser import SyslogParser


def get_parser_for_format(detected_format: str, reference_year: int | None = None) -> BaseParser | None:
    """Return the appropriate parser instance for a detected evidence format."""
    mapping: dict[str, type[BaseParser]] = {
        "auth_log": AuthLogParser,
        "syslog": SyslogParser,
        "apache_access": ApacheAccessParser,
    }
    parser_cls = mapping.get(detected_format)
    if parser_cls is None:
        return None
    return parser_cls(reference_year=reference_year)


__all__ = [
    "ApacheAccessParser",
    "AuthLogParser",
    "BaseParser",
    "SyslogParser",
    "get_parser_for_format",
]
