"""Scoring: an episode is caught if the matching rule alerts on that entity in its window.

An alert matches an episode when it is raised between the episode's start and 10 minutes
after its end, and either names the same entity or cites one of the episode's events.
Alerts matching no episode of their own rule are false positives, except "cross-fires":
alerts that fire on another rule's real attack (e.g. spraying on a stuffing burst). Those
are real attack traffic, so they are counted separately, not as false alerts on benign users.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from gatewatch.engine.core import Alert
from gatewatch.sim.labels import Episode, GroundTruth

GRACE_S = 600.0


@dataclass
class RuleTally:
    episodes: int = 0
    caught: int = 0
    evasion_episodes: int = 0
    evasion_caught: int = 0
    tp_alerts: int = 0
    fp_alerts: int = 0
    crossfire_alerts: int = 0
    ttds: list[float] = field(default_factory=list)
    days: int = 0
    by_variant: dict[str, list[int]] = field(default_factory=dict)  # variant -> [episodes, caught]

    def merge(self, o: RuleTally) -> None:
        for f in (
            "episodes",
            "caught",
            "evasion_episodes",
            "evasion_caught",
            "tp_alerts",
            "fp_alerts",
            "crossfire_alerts",
            "days",
        ):
            setattr(self, f, getattr(self, f) + getattr(o, f))
        self.ttds.extend(o.ttds)
        for v, (n, c) in o.by_variant.items():
            cur = self.by_variant.setdefault(v, [0, 0])
            cur[0] += n
            cur[1] += c


def _matches(a: Alert, ep: Episode, ev_ids: frozenset[str]) -> bool:
    if not (ep.start_ts <= a.last_event_ts <= ep.end_ts + GRACE_S):
        return False
    return a.entity_key == ep.entity_key or bool(ev_ids.intersection(a.evidence))


def score_seed(
    alerts: list[Alert],
    truth: GroundTruth,
    rule_ids: list[str],
    days: int,
    scenarios: dict[str, set[str]] | None = None,
) -> dict[str, RuleTally]:
    """Tally per rule for one simulated run. `scenarios` maps rule id -> episode types it owns."""
    owns = scenarios or {r: {r} for r in rule_ids}
    ev_sets = {ep.episode_id: frozenset(ep.event_ids) for ep in truth.episodes}
    out: dict[str, RuleTally] = {}
    for rid in rule_ids:
        t = RuleTally(days=days)
        mine = [a for a in alerts if a.rule_id == rid]
        own_eps = [e for e in truth.episodes if e.scenario_type in owns[rid]]
        for ep in own_eps:
            t.episodes += 1
            t.evasion_episodes += ep.is_evasion
            t.by_variant.setdefault(ep.variant, [0, 0])[0] += 1
            hits = [a for a in mine if _matches(a, ep, ev_sets[ep.episode_id])]
            if hits:
                t.caught += 1
                t.evasion_caught += ep.is_evasion
                t.by_variant[ep.variant][1] += 1
                t.ttds.append(min(a.last_event_ts for a in hits) - ep.start_ts)
        for a in mine:
            if any(_matches(a, ep, ev_sets[ep.episode_id]) for ep in own_eps):
                t.tp_alerts += 1
            elif any(
                _matches(a, ep, ev_sets[ep.episode_id])
                for ep in truth.episodes
                if ep not in own_eps
            ):
                t.crossfire_alerts += 1
            else:
                t.fp_alerts += 1
        out[rid] = t
    return out


def percentile(values: list[float], q: float) -> float | None:
    """Nearest-rank percentile; None for an empty list."""
    if not values:
        return None
    s = sorted(values)
    k = max(0, min(len(s) - 1, -(-int(q * len(s) * 1000) // 1000) - 1))
    return s[k]
