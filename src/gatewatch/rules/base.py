"""Rule specs: YAML holds parameters, Python holds logic. There is no rule language."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from gatewatch.engine.core import Detection, Severity
from gatewatch.engine.store import StateStore
from gatewatch.models import Event

RULES_DIR = Path(__file__).parent


@dataclass(frozen=True)
class RuleSpec:
    id: str
    version: int
    attack_id: str
    severity: Severity
    params: dict[str, Any] = field(default_factory=dict)
    enabled: bool = True


def load_spec(path: Path) -> RuleSpec:
    raw = yaml.safe_load(path.read_text())
    return RuleSpec(
        id=raw["id"],
        version=int(raw["version"]),
        attack_id=raw["attack_id"],
        severity=Severity.parse(raw["severity"]),
        params=dict(raw.get("params", {})),
        enabled=bool(raw.get("enabled", True)),
    )


class BaseRule:
    """Holds the spec so subclasses only implement `evaluate`."""

    def __init__(self, spec: RuleSpec) -> None:
        self.spec = spec
        self.id = spec.id
        self.version = spec.version
        self.attack_id = spec.attack_id
        self.params = spec.params

    def evaluate(self, store: StateStore, event: Event) -> list[Detection]:
        raise NotImplementedError
