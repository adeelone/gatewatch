"""T1110.004: many failures across many accounts from one IP (or ASN) in a short window."""

from __future__ import annotations

from gatewatch.engine.core import Detection, Severity
from gatewatch.engine.store import StateStore
from gatewatch.models import Event, EventType, Outcome
from gatewatch.rules.base import BaseRule
from gatewatch.rules.registry import register
from gatewatch.rules.util import prune, tail_ids


@register("credential_stuffing")
class CredentialStuffing(BaseRule):
    def _groups(self, event: Event) -> list[str]:
        groups = [f"ip:{event.src_ip}"]
        if self.params["group_by_asn"] and event.asn is not None:
            groups.append(f"asn:{event.asn}")
        return groups

    def evaluate(self, store: StateStore, event: Event) -> list[Detection]:
        if event.event_type is not EventType.LOGIN_ATTEMPT:
            return []
        p = self.params
        now = event.epoch
        out: list[Detection] = []
        for group in self._groups(event):
            key = f"{self.id}:{group}"
            st = store.get(key) or {"f": [], "fired": None}
            fails = prune(st["f"], now, p["window_seconds"])

            if event.outcome is Outcome.FAILURE:
                fails.append([now, event.user_key, event.id])
                accounts = {f[1] for f in fails}
                if len(fails) >= p["min_failures"] and len(accounts) >= p["min_accounts"]:
                    st["fired"] = now
                    out.append(
                        Detection(group, self.spec.severity, fails[0][0], now, tail_ids(fails, 2))
                    )
            elif event.outcome is Outcome.SUCCESS and st["fired"] is not None:
                if now - st["fired"] <= p["escalate_within_seconds"]:
                    ids = (*tail_ids(fails, 2), event.id)
                    out.append(Detection(group, Severity.HIGH, st["fired"], now, ids))

            st["f"] = fails
            store.set(key, st, ttl_s=int(p["window_seconds"]) * 2)
        return out
