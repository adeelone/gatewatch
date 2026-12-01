from __future__ import annotations

from dataclasses import replace
from typing import Any

from gatewatch.engine.core import Rule
from gatewatch.rules.base import RULES_DIR, BaseRule, RuleSpec, load_spec

# rule id -> rule class; each rule module registers itself below.
REGISTRY: dict[str, type[BaseRule]] = {}


def register(rule_id: str) -> Any:
    def deco(cls: type[BaseRule]) -> type[BaseRule]:
        REGISTRY[rule_id] = cls
        return cls

    return deco


def load_specs() -> dict[str, RuleSpec]:
    specs = (load_spec(p) for p in sorted(RULES_DIR.glob("*.yaml")))
    return {s.id: s for s in specs}


def load_rules(
    overrides: dict[str, dict[str, Any]] | None = None, only: set[str] | None = None
) -> list[Rule]:
    """Build enabled rules. `overrides` replaces params per rule id (used when tuning)."""
    import gatewatch.rules  # noqa: F401  (imports rule modules so they register)

    rules: list[Rule] = []
    for rid, spec in load_specs().items():
        if not spec.enabled or (only is not None and rid not in only):
            continue
        if overrides and rid in overrides:
            spec = replace(spec, params={**spec.params, **overrides[rid]})
        rules.append(REGISTRY[rid](spec))
    return rules
