"""`python -m gatewatch.eval.cli [tune|heldout]` prints the evaluation table."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict

from gatewatch.eval.plan_params import PLAN_PARAMS
from gatewatch.eval.report import to_markdown
from gatewatch.eval.runner import HELDOUT_SEEDS, TUNE_SEEDS, evaluate


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("seed_set", nargs="?", default="heldout", choices=["tune", "heldout"])
    ap.add_argument(
        "--plan-thresholds",
        action="store_true",
        help="score with the plan's starting thresholds instead of the tuned ones",
    )
    ap.add_argument("--json", help="also write the full report as JSON to this path")
    args = ap.parse_args()
    seeds = TUNE_SEEDS if args.seed_set == "tune" else HELDOUT_SEEDS
    overrides = PLAN_PARAMS if args.plan_thresholds else None
    report = evaluate(seeds, args.seed_set, overrides)
    print(to_markdown(report))
    if args.json:
        with open(args.json, "w") as f:
            json.dump(asdict(report), f, indent=2, sort_keys=True)


if __name__ == "__main__":
    main()
