"""Prometheus metrics, computed at scrape time so the API and the worker agree."""

from __future__ import annotations

import redis
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, generate_latest
from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily
from sqlalchemy import Engine, text

from gatewatch.service.redisstore import QUEUE_KEY, STAT_INGESTED, STAT_LAG


class _Collector:
    def __init__(self, db: Engine, r: redis.Redis) -> None:
        self.db = db
        self.r = r

    def collect(self):  # type: ignore[no-untyped-def]
        ingested = CounterMetricFamily("gatewatch_ingested_events", "Events accepted by ingest")
        ingested.add_metric([], float(self.r.get(STAT_INGESTED) or 0))
        yield ingested
        depth = GaugeMetricFamily("gatewatch_queue_depth", "Events waiting for the engine")
        depth.add_metric([], float(self.r.llen(QUEUE_KEY)))
        yield depth
        lag = GaugeMetricFamily("gatewatch_engine_lag_seconds", "Queue wait of the last batch")
        lag.add_metric([], float(self.r.get(STAT_LAG) or 0))
        yield lag
        alerts = CounterMetricFamily("gatewatch_alerts", "Alerts raised", labels=["rule"])
        with self.db.connect() as c:
            for rule, n in c.execute(text("SELECT rule_id, count(*) FROM alerts GROUP BY 1")):
                alerts.add_metric([rule], float(n))
        yield alerts


def render_metrics(db: Engine, r: redis.Redis) -> tuple[bytes, str]:
    reg = CollectorRegistry()
    reg.register(_Collector(db, r))
    return generate_latest(reg), CONTENT_TYPE_LATEST
