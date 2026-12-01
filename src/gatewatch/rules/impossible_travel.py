"""T1078: two successful logins by one user too far apart for the elapsed time."""

from __future__ import annotations

from math import asin, cos, radians, sin, sqrt

from gatewatch.engine.core import Detection, Severity
from gatewatch.engine.store import StateStore
from gatewatch.models import Event, EventType, Outcome
from gatewatch.rules.base import BaseRule
from gatewatch.rules.registry import register

SENSITIVE = {EventType.PASSWORD_CHANGE, EventType.MFA_CHANGE, EventType.DATA_EXPORT}


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    dlat, dlon = radians(lat2 - lat1), radians(lon2 - lon1)
    a = sin(dlat / 2) ** 2 + cos(radians(lat1)) * cos(radians(lat2)) * sin(dlon / 2) ** 2
    return 2 * 6371.0088 * asin(sqrt(a))


@register("impossible_travel")
class ImpossibleTravel(BaseRule):
    def evaluate(self, store: StateStore, event: Event) -> list[Detection]:
        p = self.params
        now = event.epoch
        key = f"{self.id}:{event.user_key}"
        st = store.get(key) or {"last": None, "flag": None}
        out: list[Detection] = []

        if event.event_type in SENSITIVE and st["flag"]:
            flag = st["flag"]
            if event.src_ip == flag["ip"] and now - flag["ts"] <= p["escalate_within_seconds"]:
                ids = (*flag["ids"], event.id)
                out.append(Detection(event.user_key, Severity.HIGH, flag["first"], now, ids))

        is_login = event.event_type is EventType.LOGIN_ATTEMPT and event.outcome is Outcome.SUCCESS
        if is_login and event.lat is not None and event.lon is not None:
            skip = event.asn is not None and event.asn in p["ignore_asns"]
            last = st["last"]
            if last and not skip:
                km = haversine_km(last["lat"], last["lon"], event.lat, event.lon)
                hours = max(now - last["ts"], 1.0) / 3600
                if km > p["min_distance_km"] and km / hours > p["min_speed_kmh"]:
                    ids = (last["id"], event.id)
                    out.append(Detection(event.user_key, self.spec.severity, last["ts"], now, ids))
                    st["flag"] = {"ip": event.src_ip, "ts": now, "first": last["ts"], "ids": ids}
            if not skip:
                st["last"] = {
                    "ts": now,
                    "lat": event.lat,
                    "lon": event.lon,
                    "id": event.id,
                }
        store.set(key, st, ttl_s=86400)
        return out
