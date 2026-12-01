from __future__ import annotations

from datetime import UTC, datetime, timedelta

from gatewatch.engine import Alert, DictStore, Engine
from gatewatch.models import Event
from gatewatch.rules.registry import load_rules

T0 = datetime(2026, 1, 1, 9, 0, tzinfo=UTC)
_n = 0


def make(secs: float, **kw: object) -> Event:
    """Build an event `secs` after T0. Defaults: a failed login from 198.51.100.7."""
    global _n
    _n += 1
    base: dict[str, object] = {
        "id": f"e{_n}",
        "ts": T0 + timedelta(seconds=secs),
        "user_key": "u1",
        "src_ip": "198.51.100.7",
        "event_type": "login_attempt",
        "outcome": "failure",
    }
    base.update(kw)
    return Event(**base)  # type: ignore[arg-type]


# The unit tests pin the plan's starting thresholds so they test rule logic, not tuning.
MB = 1024 * 1024
PLAN_PARAMS: dict[str, dict[str, object]] = {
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


def run(rule_id: str, events: list[Event], **overrides: object) -> list[Alert]:
    params = {**PLAN_PARAMS[rule_id], **overrides}
    engine = Engine(load_rules({rule_id: params}, {rule_id}), DictStore())
    out: list[Alert] = []
    for e in sorted(events, key=lambda x: x.ts):
        out.extend(engine.process(e))
    return out
