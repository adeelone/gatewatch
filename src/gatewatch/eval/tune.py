"""Threshold tuning on the TUNE seeds only (1-20). Never touches the held-out seeds.

Selection rule, fixed before looking at any results: among candidate parameter sets, keep
those with at most 0.5 false alerts per day and precision of at least 0.8, then take the
highest recall. Ties go to fewer false alerts, then to the candidate nearest the plan's
starting thresholds (listed first in each grid).

Fallback, added after the first pass showed that two rules (impossible travel and MFA
fatigue) had no candidate meeting both constraints: for those, take the candidate with the
highest precision x recall. Tuning is written to docs/TUNING.md; `--apply` updates the YAML.
"""

from __future__ import annotations

import itertools
import sys
from pathlib import Path
from typing import Any

import yaml

from gatewatch.eval.runner import TUNE_SEEDS, RuleResult, evaluate
from gatewatch.sim.cities import VPN_ASNS

MB = 1024 * 1024
MAX_FP_PER_DAY = 0.5
MIN_PRECISION = 0.8

# The first value in every list is the plan's starting guess.
GRIDS: dict[str, dict[str, list[Any]]] = {
    "credential_stuffing": {
        "min_failures": [20, 10, 15, 30],
        "min_accounts": [15, 8, 10, 20],
        "group_by_asn": [True, False],
    },
    "password_spraying": {
        "min_accounts": [10, 6, 8, 15, 20, 30],
        "window_seconds": [3600, 1800, 7200],
    },
    "impossible_travel": {
        "ignore_asns": [[], list(VPN_ASNS)],
        "min_distance_km": [500, 300, 1000],
        "min_speed_kmh": [900, 700, 1200],
    },
    "mfa_fatigue": {
        "min_prompts": [5, 4, 6, 7, 8],
        "window_seconds": [600, 300, 900],
    },
    "takeover_export": {
        "min_export_bytes": [50 * MB, 20 * MB, 100 * MB],
        "change_within_seconds": [1800, 900, 3600],
        "export_within_seconds": [3600, 1800, 7200],
    },
}


def candidates(grid: dict[str, list[Any]]) -> list[dict[str, Any]]:
    keys = list(grid)
    combos = [dict(zip(keys, v, strict=True)) for v in itertools.product(*grid.values())]
    if "min_failures" in grid:  # can't need more accounts than failures
        combos = [c for c in combos if c["min_accounts"] <= c["min_failures"]]
    return combos


def pick(rows: list[tuple[dict[str, Any], RuleResult]]) -> tuple[dict[str, Any], RuleResult] | None:
    ok = [
        (i, p, r)
        for i, (p, r) in enumerate(rows)
        if r.fp_per_day <= MAX_FP_PER_DAY and (r.precision or 0.0) >= MIN_PRECISION
    ]
    if not ok:
        i, p, r = max(
            ((i, p, r) for i, (p, r) in enumerate(rows)),
            key=lambda x: ((x[2].precision or 0.0) * (x[2].recall or 0.0), -x[2].fp_per_day, -x[0]),
        )
        return p, r
    best = min(ok, key=lambda x: (-(x[2].recall or 0.0), x[2].fp_per_day, x[0]))
    return best[1], best[2]


def _fmt(x: float | None) -> str:
    return "n/a" if x is None else f"{x:.2f}"


def main() -> None:
    from gatewatch.rules.base import RULES_DIR

    chosen: dict[str, dict[str, Any]] = {}
    log = [
        "# Tuning log (seeds 1-20 only)\n",
        "Every candidate tried, scored on the tuning seeds. Held-out seeds were not used.\n",
        "Selection: highest recall with precision >= 0.8 and <= 0.5 false alerts/day; "
        "fallback (nothing qualified): highest precision x recall.\n",
    ]
    for rid, grid in GRIDS.items():
        rows: list[tuple[dict[str, Any], RuleResult]] = []
        for params in candidates(grid):
            rep = evaluate(TUNE_SEEDS, "tune", {rid: params}, only={rid})
            rows.append((params, rep.results[0]))
        best = pick(rows)
        assert best is not None
        chosen[rid] = best[0]
        log += [
            f"\n## {rid}\n",
            "| params | recall | evasion recall | precision | false alerts/day |",
        ]
        log.append("|---|---|---|---|---|")
        for params, r in rows:
            mark = " **(chosen)**" if params == best[0] else ""
            log.append(
                f"| `{params}`{mark} | {_fmt(r.recall)} | {_fmt(r.evasion_recall)} | "
                f"{_fmt(r.precision)} | {r.fp_per_day:.2f} |"
            )
        print(f"CHOSEN {rid}: {best[0]}", flush=True)
    Path("docs/TUNING.md").write_text("\n".join(log) + "\n")
    if "--apply" in sys.argv:
        for rid, params in chosen.items():
            path = RULES_DIR / f"{rid}.yaml"
            spec = yaml.safe_load(path.read_text())
            spec["version"] += 1
            spec["params"].update(params)
            path.write_text(yaml.safe_dump(spec, sort_keys=False))
        print("applied", flush=True)


if __name__ == "__main__":
    main()
