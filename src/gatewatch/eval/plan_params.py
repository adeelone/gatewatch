"""The plan's starting thresholds, kept so the effect of tuning can be shown."""

from __future__ import annotations

from typing import Any

MB = 1024 * 1024

PLAN_PARAMS: dict[str, dict[str, Any]] = {
    "credential_stuffing": {"min_failures": 20, "min_accounts": 15, "group_by_asn": True},
    "password_spraying": {"min_accounts": 10, "window_seconds": 3600},
    "impossible_travel": {"ignore_asns": [], "min_distance_km": 500, "min_speed_kmh": 900},
    "mfa_fatigue": {"min_prompts": 5, "window_seconds": 600},
    "takeover_export": {
        "min_export_bytes": 50 * MB,
        "change_within_seconds": 1800,
        "export_within_seconds": 3600,
    },
}
