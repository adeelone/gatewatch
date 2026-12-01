"""T1110.003: a few guesses per account across many accounts, from one IP or /24, over an hour."""

from __future__ import annotations

import ipaddress
from collections import Counter

from gatewatch.engine.core import Detection
from gatewatch.engine.store import StateStore
from gatewatch.models import Event, EventType, Outcome
from gatewatch.rules.base import BaseRule
from gatewatch.rules.registry import register
from gatewatch.rules.util import prune, tail_ids


def slash24(ip: str) -> str | None:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if addr.version != 4:
        return None
    return str(ipaddress.ip_network(f"{ip}/24", strict=False))


@register("password_spraying")
class PasswordSpraying(BaseRule):
    def evaluate(self, store: StateStore, event: Event) -> list[Detection]:
        if event.event_type is not EventType.LOGIN_ATTEMPT or event.outcome is not Outcome.FAILURE:
            return []
        p = self.params
        now = event.epoch
        groups = [f"ip:{event.src_ip}"]
        net = slash24(event.src_ip)
        if net:
            groups.append(f"net:{net}")
        out: list[Detection] = []
        for group in groups:
            key = f"{self.id}:{group}"
            st = store.get(key) or {"f": []}
            fails = prune(st["f"], now, p["window_seconds"])
            fails.append([now, event.user_key, event.id])
            per_account = Counter(f[1] for f in fails)
            hits = [
                a
                for a, n in per_account.items()
                if p["min_failures_per_account"] <= n <= p["max_failures_per_account"]
            ]
            if len(hits) >= p["min_accounts"]:
                out.append(
                    Detection(group, self.spec.severity, fails[0][0], now, tail_ids(fails, 2))
                )
            st["f"] = fails
            store.set(key, st, ttl_s=int(p["window_seconds"]) * 2)
        return out
