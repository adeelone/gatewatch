import json

import redis

from gatewatch.service.redisstore import EventQueue
from gatewatch.sim import simulate
from tests.service.conftest import Api


def test_worker_survives_unreadable_queue_items(api: Api) -> None:
    good = simulate(2, days=14, n_users=60).events[:3]
    EventQueue(api.rds).push(good)
    bad = json.loads(good[0].model_dump_json()) | {"reason": "nul\x00byte", "id": "bad-1"}
    api.rds.rpush("gw:queue", "not json at all", json.dumps({"q": 1.0, "e": bad}), "{}")
    assert api.worker().drain() == 3  # the three good events; the three bad items are dropped
    with api.admin_engine().connect() as c:
        from sqlalchemy import text

        assert c.execute(text("SELECT count(*) FROM events")).scalar_one() == 3


def test_worker_is_idempotent_for_redelivered_events(api: Api, rds: redis.Redis) -> None:
    evs = simulate(2, days=14, n_users=60).events[:5]
    q = EventQueue(rds)
    q.push(evs)
    q.push(evs)  # the same event ids delivered twice
    api.worker().drain()
    with api.admin_engine().connect() as c:
        from sqlalchemy import text

        assert c.execute(text("SELECT count(*) FROM events")).scalar_one() == 5
