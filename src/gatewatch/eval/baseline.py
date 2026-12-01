"""The naive comparison rule: alert on any 5 failed logins in 10 minutes from one IP."""

from __future__ import annotations

from gatewatch.engine.core import Detection, Severity
from gatewatch.engine.store import StateStore
from gatewatch.models import Event, EventType, Outcome
from gatewatch.rules.base import BaseRule, RuleSpec
from gatewatch.rules.util import prune, tail_ids

BASELINE_ID = "naive_baseline"
# The baseline is graded against every credential-guessing episode.
BASELINE_SCENARIOS = {"credential_stuffing", "password_spraying"}


class NaiveBaseline(BaseRule):
    def __init__(self) -> None:
        super().__init__(
            RuleSpec(
                BASELINE_ID,
                1,
                "T1110",
                Severity.LOW,
                {"window_seconds": 600, "min_failures": 5},
            )
        )

    def evaluate(self, store: StateStore, event: Event) -> list[Detection]:
        if event.event_type is not EventType.LOGIN_ATTEMPT or event.outcome is not Outcome.FAILURE:
            return []
        key = f"{self.id}:{event.src_ip}"
        st = store.get(key) or {"f": []}
        fails = prune(st["f"], event.epoch, self.params["window_seconds"])
        fails.append([event.epoch, event.id])
        st["f"] = fails
        store.set(key, st, ttl_s=1200)
        if len(fails) >= self.params["min_failures"]:
            return [
                Detection(
                    f"ip:{event.src_ip}", Severity.LOW, fails[0][0], event.epoch, tail_ids(fails, 1)
                )
            ]
        return []
