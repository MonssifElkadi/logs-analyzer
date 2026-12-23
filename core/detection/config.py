"""Configurable thresholds and time windows for TraceBack detection rules."""

from dataclasses import dataclass


@dataclass(frozen=True)
class DetectionConfig:
    """Transparent parameters governing rule-based DFIR detections."""

    failure_threshold: int = 5
    failure_window_minutes: int = 10
    brute_success_prior_failures: int = 3
    brute_success_window_minutes: int = 30
    account_creation_lookback_minutes: int = 60
    http_404_threshold: int = 8
    http_window_minutes: int = 10
    cross_source_window_minutes: int = 30
