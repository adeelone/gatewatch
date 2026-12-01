"""Redis-backed pieces: the engine's state store, the event queue and the rate limiter."""

from __future__ import annotations

import json
import logging
import time
from typing import Any

import redis

from gatewatch.engine.store import JSON
from gatewatch.models import Event

log = logging.getLogger("gatewatch.queue")
QUEUE_KEY = "gw:queue"
STATE_PREFIX = "gw:st:"
STAT_INGESTED = "gw:stat:ingested"
STAT_LAG = "gw:stat:lag"


class RedisStore:
    """StateStore on Redis. Values are JSON, exactly what the dict store holds in tests."""

    def __init__(self, r: redis.Redis) -> None:
        self.r = r

    def get(self, key: str) -> JSON | None:
        raw = self.r.get(STATE_PREFIX + key)
        return None if raw is None else json.loads(raw)

    def set(self, key: str, value: JSON, ttl_s: int | None = None) -> None:
        self.r.set(STATE_PREFIX + key, json.dumps(value), ex=ttl_s)

    def delete(self, key: str) -> None:
        self.r.delete(STATE_PREFIX + key)


class EventQueue:
    def __init__(self, r: redis.Redis) -> None:
        self.r = r

    def push(self, events: list[Event]) -> None:
        now = time.time()
        payload = [json.dumps({"q": now, "e": json.loads(e.model_dump_json())}) for e in events]
        pipe = self.r.pipeline()
        pipe.rpush(QUEUE_KEY, *payload)
        pipe.incrby(STAT_INGESTED, len(events))
        pipe.execute()

    def pop_batch(self, n: int) -> list[tuple[float, Event]]:
        raw: Any = self.r.lpop(QUEUE_KEY, n)
        out: list[tuple[float, Event]] = []
        for item in raw or []:
            try:
                d = json.loads(item)
                out.append((float(d["q"]), Event.model_validate(d["e"])))
            except (ValueError, KeyError, TypeError):  # includes pydantic.ValidationError
                log.error("dropped an unreadable queue item")  # never wedge the worker on one
        return out

    def depth(self) -> int:
        return int(self.r.llen(QUEUE_KEY))


# One atomic step: increment and (on the first hit) set the window expiry. Because Redis runs
# a script without interleaving, parallel requests can never both read "9" and both pass.
_LIMIT_LUA = """
local c = redis.call('INCR', KEYS[1])
if c == 1 then redis.call('EXPIRE', KEYS[1], ARGV[2]) end
if c <= tonumber(ARGV[1]) then return 1 end
return 0
"""


class RateLimiter:
    def __init__(self, r: redis.Redis, limit: int, window_s: int = 60) -> None:
        self.limit = limit
        self.window_s = window_s
        self._script = r.register_script(_LIMIT_LUA)

    def allow(self, key_id: str) -> bool:
        return bool(self._script(keys=[f"gw:rl:{key_id}"], args=[self.limit, self.window_s]))
