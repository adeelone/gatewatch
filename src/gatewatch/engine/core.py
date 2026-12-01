"""Pure detection engine: every window is measured in event time."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Protocol

from gatewatch.engine.store import StateStore
from gatewatch.models import Event


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, name: str) -> Severity:
        return cls[name.upper()]


@dataclass(frozen=True)
class Detection:
    """What a rule returns when it fires; the engine turns it into an Alert."""

    entity_key: str
    severity: Severity
    first_event_ts: float
    last_event_ts: float
    evidence: tuple[str, ...]


@dataclass(frozen=True)
class Alert:
    rule_id: str
    rule_version: int
    severity: Severity
    attack_id: str
    entity_key: str
    first_event_ts: float
    last_event_ts: float
    dedup_key: str
    evidence: tuple[str, ...] = field(default_factory=tuple)
    status: str = "open"


class Rule(Protocol):
    id: str
    version: int
    attack_id: str

    def evaluate(self, store: StateStore, event: Event) -> list[Detection]: ...


class Engine:
    """Runs rules over events, deduplicating per (rule, entity) with a cooldown.

    A repeat detection inside the cooldown is dropped unless it is *more severe*
    than the last alert for that entity (e.g. stuffing followed by a success).
    """

    def __init__(self, rules: list[Rule], store: StateStore, cooldown_s: int = 900) -> None:
        self.rules = rules
        self.store = store
        self.cooldown_s = cooldown_s

    def process(self, event: Event) -> list[Alert]:
        alerts: list[Alert] = []
        for rule in self.rules:
            for det in rule.evaluate(self.store, event):
                alert = self._dedup(rule, det)
                if alert is not None:
                    alerts.append(alert)
        return alerts

    def _dedup(self, rule: Rule, det: Detection) -> Alert | None:
        key = f"dedup:{rule.id}:{det.entity_key}"
        last = self.store.get(key)
        if last is not None and det.last_event_ts - last["ts"] < self.cooldown_s:
            if det.severity <= last["sev"]:
                return None
            episode = last["episode"]
        else:
            episode = int(det.last_event_ts)  # when the alert was raised, so keys never repeat
        self.store.set(
            key,
            {"ts": det.last_event_ts, "sev": int(det.severity), "episode": episode},
            ttl_s=self.cooldown_s * 2,
        )
        return Alert(
            rule_id=rule.id,
            rule_version=rule.version,
            severity=det.severity,
            attack_id=rule.attack_id,
            entity_key=det.entity_key,
            first_event_ts=det.first_event_ts,
            last_event_ts=det.last_event_ts,
            dedup_key=f"{rule.id}:{det.entity_key}:{episode}:{int(det.severity)}",
            evidence=det.evidence,
        )
