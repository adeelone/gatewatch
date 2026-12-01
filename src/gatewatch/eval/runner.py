from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass, field
from typing import Any

from gatewatch.engine import Alert, DictStore, Engine
from gatewatch.engine.core import Rule
from gatewatch.eval.baseline import BASELINE_ID, BASELINE_SCENARIOS, NaiveBaseline
from gatewatch.eval.scoring import RuleTally, percentile, score_seed
from gatewatch.rules.registry import load_rules, load_specs
from gatewatch.sim import SimResult, simulate

TUNE_SEEDS = list(range(1, 21))
HELDOUT_SEEDS = list(range(100, 120))

_sim_cache: dict[tuple[int, int, int], SimResult] = {}


def cached_sim(seed: int, days: int = 14, n_users: int = 500) -> SimResult:
    k = (seed, days, n_users)
    if k not in _sim_cache:
        _sim_cache[k] = simulate(seed, days, n_users)
    return _sim_cache[k]


def replay(sim: SimResult, rules: list[Rule]) -> list[Alert]:
    """Feed simulated events straight into the same engine the service uses."""
    engine = Engine(rules, DictStore())
    alerts: list[Alert] = []
    for ev in sim.events:
        alerts.extend(engine.process(ev))
    return alerts


@dataclass
class RuleResult:
    rule_id: str
    episodes: int
    caught: int
    tp: int
    fp: int
    fn: int
    crossfire: int
    precision: float | None
    recall: float | None
    evasion_recall: float | None
    fp_per_day: float
    ttd_p50_s: float | None
    ttd_p95_s: float | None
    recall_by_variant: dict[str, float | None] = field(default_factory=dict)


@dataclass
class EvalReport:
    seed_set: str
    seeds: list[int]
    sim_version: str
    git_sha: str
    rule_versions: dict[str, Any]
    results: list[RuleResult] = field(default_factory=list)


def _ratio(a: int, b: int) -> float | None:
    return a / b if b else None


def to_result(rid: str, t: RuleTally) -> RuleResult:
    return RuleResult(
        rule_id=rid,
        episodes=t.episodes,
        caught=t.caught,
        tp=t.tp_alerts,
        fp=t.fp_alerts,
        fn=t.episodes - t.caught,
        crossfire=t.crossfire_alerts,
        precision=_ratio(t.tp_alerts, t.tp_alerts + t.fp_alerts),
        recall=_ratio(t.caught, t.episodes),
        evasion_recall=_ratio(t.evasion_caught, t.evasion_episodes),
        fp_per_day=t.fp_alerts / t.days if t.days else 0.0,
        ttd_p50_s=percentile(t.ttds, 0.5),
        ttd_p95_s=percentile(t.ttds, 0.95),
        recall_by_variant={v: _ratio(c, n) for v, (n, c) in sorted(t.by_variant.items())},
    )


def git_sha() -> str:
    env = os.environ.get("GIT_SHA")  # set at image build time, where there is no .git
    if env:
        return env[:12]
    try:
        out = subprocess.run(  # noqa: S603
            ["git", "rev-parse", "--short", "HEAD"],  # noqa: S607
            capture_output=True,
            text=True,
            check=True,
        )
        return out.stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def evaluate(
    seeds: list[int],
    seed_set: str,
    overrides: dict[str, dict[str, Any]] | None = None,
    days: int = 14,
    n_users: int = 500,
    only: set[str] | None = None,
) -> EvalReport:
    """Run every seed and aggregate per-rule tallies. Deterministic: no clocks involved."""
    tallies: dict[str, RuleTally] = {}
    version = ""
    for seed in seeds:
        sim = cached_sim(seed, days, n_users)
        version = sim.version
        rules = load_rules(overrides, only)
        if only is None:
            rules.append(NaiveBaseline())
        rule_ids = [r.id for r in rules]
        scen = {r: {r} for r in rule_ids}
        scen[BASELINE_ID] = BASELINE_SCENARIOS
        alerts = replay(sim, rules)
        for rid, t in score_seed(alerts, sim.truth, rule_ids, days, scen).items():
            tallies.setdefault(rid, RuleTally()).merge(t)
    specs = load_specs()
    versions: dict[str, Any] = {
        rid: {"version": s.version, "params": {**s.params, **(overrides or {}).get(rid, {})}}
        for rid, s in specs.items()
    }
    report = EvalReport(seed_set, seeds, version, git_sha(), versions)
    report.results = [to_result(rid, t) for rid, t in tallies.items()]
    return report
