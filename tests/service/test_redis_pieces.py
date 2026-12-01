import json
import threading

import redis

from gatewatch.engine import DictStore, Engine
from gatewatch.rules.registry import load_rules
from gatewatch.service.redisstore import EventQueue, RateLimiter, RedisStore
from gatewatch.sim import simulate


def test_store_roundtrip_and_ttl(rds: redis.Redis) -> None:
    s = RedisStore(rds)
    assert s.get("k") is None
    s.set("k", {"a": [1, 2, {"b": None}]}, ttl_s=100)
    assert s.get("k") == {"a": [1, 2, {"b": None}]}
    assert 0 < rds.ttl("gw:st:k") <= 100
    s.delete("k")
    assert s.get("k") is None


def test_redis_and_dict_stores_give_identical_alerts(rds: redis.Redis) -> None:
    """The service and the evaluator run the same rule code and must agree exactly."""
    sim = simulate(1, days=14, n_users=150)
    a = Engine(load_rules(), DictStore())
    b = Engine(load_rules(), RedisStore(rds))
    for ev in sim.events:
        assert a.process(ev) == b.process(ev)


def test_queue_roundtrip(rds: redis.Redis) -> None:
    evs = simulate(2, days=14, n_users=60).events[:5]
    q = EventQueue(rds)
    q.push(evs)
    assert q.depth() == 5
    got = q.pop_batch(10)
    assert [e for _, e in got] == evs
    assert q.depth() == 0 and q.pop_batch(10) == []
    assert int(rds.get("gw:stat:ingested") or 0) == 5
    json.dumps(got[0][0])  # enqueue time is a plain float


def test_rate_limit_is_atomic_under_parallel_requests(rds: redis.Redis) -> None:
    """50 simultaneous requests against a limit of 10 must let exactly 10 through."""
    rl = RateLimiter(rds, limit=10, window_s=60)
    results: list[bool] = []
    lock = threading.Lock()
    barrier = threading.Barrier(50)

    def hit() -> None:
        barrier.wait()
        ok = rl.allow("k1")
        with lock:
            results.append(ok)

    threads = [threading.Thread(target=hit) for _ in range(50)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sum(results) == 10


def test_rate_limit_is_per_key_and_resets_with_the_window(rds: redis.Redis) -> None:
    rl = RateLimiter(rds, limit=2, window_s=60)
    assert [rl.allow("a") for _ in range(3)] == [True, True, False]
    assert rl.allow("b")
    rds.delete("gw:rl:a")  # what window expiry does
    assert rl.allow("a")
