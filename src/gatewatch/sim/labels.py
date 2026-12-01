"""Ground truth. Lives apart from events: detectors and the engine never import this module."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Episode:
    episode_id: str
    scenario_type: str  # the rule id that is meant to catch it
    variant: str  # "fast", "slow" (evasion) or "spread" (evasion)
    entity_key: str
    start_ts: float
    end_ts: float
    seed: int
    event_ids: tuple[str, ...] = ()

    @property
    def is_evasion(self) -> bool:
        return self.variant != "fast"


@dataclass
class GroundTruth:
    episodes: list[Episode] = field(default_factory=list)

    def event_to_episode(self) -> dict[str, str]:
        return {eid: ep.episode_id for ep in self.episodes for eid in ep.event_ids}
