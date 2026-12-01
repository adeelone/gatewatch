"""T1078 then T1567 (closest match): new device/country login, credential change, big export.

Sequence per user: login from a device or country never seen before -> password or MFA
change within `change_within_seconds` -> export over `min_export_bytes` within
`export_within_seconds` of the change. Only the full sequence alerts.
"""

from __future__ import annotations

from gatewatch.engine.core import Detection
from gatewatch.engine.store import StateStore
from gatewatch.models import Event, EventType, Outcome
from gatewatch.rules.base import BaseRule
from gatewatch.rules.registry import register

CHANGES = {EventType.PASSWORD_CHANGE, EventType.MFA_CHANGE}


@register("takeover_export")
class TakeoverExport(BaseRule):
    def evaluate(self, store: StateStore, event: Event) -> list[Detection]:
        p = self.params
        now = event.epoch
        key = f"{self.id}:{event.user_key}"
        st = store.get(key) or {"devices": [], "countries": [], "logins": 0, "seq": None}
        out: list[Detection] = []
        seq = st["seq"]

        # expire a stalled sequence by event time
        if seq and seq["stage"] == 1 and now - seq["t_login"] > p["change_within_seconds"]:
            seq = None
        if seq and seq["stage"] == 2 and now - seq["t_change"] > p["export_within_seconds"]:
            seq = None

        if event.event_type is EventType.LOGIN_ATTEMPT and event.outcome is Outcome.SUCCESS:
            new_dev = event.device_id is not None and event.device_id not in st["devices"]
            new_ctry = event.country is not None and event.country not in st["countries"]
            if st["logins"] >= p["min_history_logins"] and (new_dev or new_ctry):
                seq = {"stage": 1, "t_login": now, "ids": [event.id], "t_change": None}
            st["logins"] += 1
            if event.device_id and event.device_id not in st["devices"]:
                st["devices"].append(event.device_id)
            if event.country and event.country not in st["countries"]:
                st["countries"].append(event.country)
        elif event.event_type in CHANGES and seq and seq["stage"] == 1:
            seq = {**seq, "stage": 2, "t_change": now, "ids": [*seq["ids"], event.id]}
        elif event.event_type is EventType.DATA_EXPORT and seq and seq["stage"] == 2:
            if (event.bytes_out or 0) >= p["min_export_bytes"]:
                ids = (*seq["ids"], event.id)
                out.append(Detection(event.user_key, self.spec.severity, seq["t_login"], now, ids))
                seq = None

        st["seq"] = seq
        store.set(key, st, ttl_s=86400 * 30)
        return out
