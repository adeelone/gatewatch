"""T1621: a burst of denied or unanswered push prompts, then (worse) an approval."""

from __future__ import annotations

from gatewatch.engine.core import Detection, Severity
from gatewatch.engine.store import StateStore
from gatewatch.models import Event, EventType, Outcome
from gatewatch.rules.base import BaseRule
from gatewatch.rules.registry import register
from gatewatch.rules.util import prune, tail_ids

BAD = {Outcome.DENIED, Outcome.TIMEOUT}


@register("mfa_fatigue")
class MfaFatigue(BaseRule):
    def evaluate(self, store: StateStore, event: Event) -> list[Detection]:
        if event.event_type is not EventType.MFA_CHALLENGE:
            return []
        p = self.params
        now = event.epoch
        key = f"{self.id}:{event.user_key}"
        st = store.get(key) or {"p": [], "fired": None}
        prompts = prune(st["p"], now, p["window_seconds"])
        out: list[Detection] = []

        if event.outcome in BAD:
            prompts.append([now, event.id])
            if len(prompts) >= p["min_prompts"]:
                st["fired"] = now
                out.append(
                    Detection(
                        event.user_key, self.spec.severity, prompts[0][0], now, tail_ids(prompts, 1)
                    )
                )
        elif event.outcome is Outcome.APPROVED and p["escalate_on_approval"]:
            if st["fired"] is not None and now - st["fired"] < p["window_seconds"]:
                ids = (*tail_ids(prompts, 1), event.id)
                out.append(Detection(event.user_key, Severity.CRITICAL, st["fired"], now, ids))

        st["p"] = prompts
        store.set(key, st, ttl_s=int(p["window_seconds"]) * 2)
        return out
