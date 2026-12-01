"""Consumes the Redis queue, runs the engine and writes events, alerts and evidence to Postgres.

Run one worker per queue: the rule state read-modify-write is not locked across workers.
"""

from __future__ import annotations

import logging
import time
from datetime import UTC, datetime
from typing import Any

import redis
from sqlalchemy import Engine, text

from gatewatch.engine import Alert
from gatewatch.engine import Engine as RuleEngine
from gatewatch.models import Event
from gatewatch.rules.registry import load_rules, load_specs
from gatewatch.service.redisstore import STAT_LAG, EventQueue, RedisStore

log = logging.getLogger("gatewatch.worker")


def _ts(x: float) -> datetime:
    return datetime.fromtimestamp(x, UTC)


def sync_rules(db: Engine) -> None:
    """Record each rule version with its parameters; a change must bump the version."""
    import json

    with db.begin() as c:
        for s in load_specs().values():
            params = json.dumps(s.params, sort_keys=True)
            existing = c.execute(
                text("SELECT params FROM rules WHERE id=:i AND version=:v"),
                {"i": s.id, "v": s.version},
            ).scalar()
            if existing is None:
                c.execute(
                    text(
                        "INSERT INTO rules (id, version, attack_id, severity, params, enabled) "
                        "VALUES (:i,:v,:a,:s,CAST(:p AS jsonb),:e)"
                    ),
                    {
                        "i": s.id,
                        "v": s.version,
                        "a": s.attack_id,
                        "s": s.severity.name.lower(),
                        "p": params,
                        "e": s.enabled,
                    },
                )
            elif existing != s.params:
                log.warning("rule params changed without a version bump: %s v%s", s.id, s.version)


def _event_row(e: Event) -> dict[str, Any]:
    d = e.model_dump(mode="python")
    d["event_type"] = e.event_type.value
    d["outcome"] = e.outcome.value
    return d


class Worker:
    def __init__(self, db: Engine, r: redis.Redis, batch: int = 500) -> None:
        self.db = db
        self.r = r
        self.queue = EventQueue(r)
        self.batch = batch
        self.engine = RuleEngine(load_rules(), RedisStore(r))

    def run_once(self) -> int:
        items = self.queue.pop_batch(self.batch)
        if not items:
            return 0
        events = [e for _, e in items]
        alerts: list[Alert] = []
        for e in events:
            alerts.extend(self.engine.process(e))
        self._write(events, alerts)
        self.r.set(STAT_LAG, max(0.0, time.time() - items[-1][0]))
        return len(items)

    def drain(self) -> int:
        total = 0
        while (n := self.run_once()) > 0:
            total += n
        return total

    _INSERT_EVENT = (
        "INSERT INTO events (id, ts, user_key, src_ip, asn, country, lat, lon, "
        "event_type, outcome, reason, device_id, user_agent, mfa_method, bytes_out) "
        "VALUES (:id,:ts,:user_key,:src_ip,:asn,:country,:lat,:lon,:event_type,"
        ":outcome,:reason,:device_id,:user_agent,:mfa_method,:bytes_out) "
        "ON CONFLICT (id) DO NOTHING"
    )

    def _write(self, events: list[Event], alerts: list[Alert]) -> None:
        self._write_events(events)
        self._write_alerts(alerts)

    def _write_events(self, events: list[Event]) -> None:
        """Batch insert; if the database rejects the batch, isolate the bad row, keep the rest."""
        rows = [_event_row(e) for e in events]
        try:
            with self.db.begin() as c:
                c.execute(text(self._INSERT_EVENT), rows)
            return
        except Exception:
            log.exception("batch insert failed; retrying row by row")
        for row in rows:
            try:
                with self.db.begin() as c:
                    c.execute(text(self._INSERT_EVENT), row)
            except Exception:
                log.error(
                    "dropped one event the database rejected", extra={"fields": {"id": row["id"]}}
                )

    def _write_alerts(self, alerts: list[Alert]) -> None:
        with self.db.begin() as c:
            for a in alerts:
                aid = c.execute(
                    text(
                        "INSERT INTO alerts (rule_id, rule_version, severity, attack_id, "
                        "entity_key, first_event_ts, last_event_ts, dedup_key) "
                        "VALUES (:r,:v,:s,:a,:e,:f,:l,:d) ON CONFLICT (dedup_key) DO NOTHING "
                        "RETURNING id"
                    ),
                    {
                        "r": a.rule_id,
                        "v": a.rule_version,
                        "s": a.severity.name.lower(),
                        "a": a.attack_id,
                        "e": a.entity_key,
                        "f": _ts(a.first_event_ts),
                        "l": _ts(a.last_event_ts),
                        "d": a.dedup_key,
                    },
                ).scalar()
                if aid is not None and a.evidence:
                    c.execute(
                        text("INSERT INTO alert_evidence VALUES (:a,:e,:p)"),
                        [{"a": aid, "e": eid, "p": i} for i, eid in enumerate(a.evidence)],
                    )

    def loop(self) -> None:
        while True:
            if self.run_once() == 0:
                time.sleep(0.2)


def main() -> None:
    from gatewatch.service.config import Settings
    from gatewatch.service.db import make_engine
    from gatewatch.service.logs import setup_logging

    setup_logging()
    s = Settings.from_env()
    db = make_engine(s.database_url)
    sync_rules(db)
    Worker(db, redis.Redis.from_url(s.redis_url, decode_responses=True)).loop()


if __name__ == "__main__":
    main()
