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


def run(rule_id: str, events: list[Event], **overrides: object) -> list[Alert]:
    engine = Engine(load_rules({rule_id: overrides} if overrides else None, {rule_id}), DictStore())
    out: list[Alert] = []
    for e in sorted(events, key=lambda x: x.ts):
        out.extend(engine.process(e))
    return out
