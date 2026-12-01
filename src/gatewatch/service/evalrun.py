"""Run an evaluation from the API and store it: eval_runs, eval_results and lab ground truth."""

from __future__ import annotations

import json
import logging
from dataclasses import asdict
from datetime import UTC, datetime

from sqlalchemy import Engine, create_engine, text

from gatewatch.eval.runner import HELDOUT_SEEDS, TUNE_SEEDS, cached_sim, evaluate, git_sha
from gatewatch.rules.registry import load_specs

log = logging.getLogger("gatewatch.eval")

SEED_SETS = {"tune": (TUNE_SEEDS, 500), "heldout": (HELDOUT_SEEDS, 500), "smoke": ([1, 2], 120)}


def create_run(db: Engine, seed_set: str) -> int:
    versions = {s.id: {"version": s.version, "params": s.params} for s in load_specs().values()}
    with db.begin() as c:
        return int(
            c.execute(
                text(
                    "INSERT INTO eval_runs (seed_set, rule_versions, git_sha) "
                    "VALUES (:s, CAST(:v AS jsonb), :g) RETURNING id"
                ),
                {"s": seed_set, "v": json.dumps(versions), "g": git_sha()},
            ).scalar_one()
        )


def execute_run(db: Engine, eval_url: str | None, run_id: int, seed_set: str) -> None:
    seeds, n_users = SEED_SETS[seed_set]
    try:
        report = evaluate(seeds, seed_set, n_users=n_users)
        with db.begin() as c:
            for r in report.results:
                d = {k: v for k, v in asdict(r).items() if k != "recall_by_variant"}
                c.execute(
                    text(
                        "INSERT INTO eval_results (run_id, rule_id, episodes, tp, fp, fn, "
                        "crossfire, precision, recall, evasion_recall, ttd_p50_s, ttd_p95_s, "
                        "fp_per_day) VALUES (:run_id,:rule_id,:episodes,:tp,:fp,:fn,:crossfire,"
                        ":precision,:recall,:evasion_recall,:ttd_p50_s,:ttd_p95_s,:fp_per_day)"
                    ),
                    {**d, "run_id": run_id},
                )
            c.execute(
                text(
                    "UPDATE eval_runs SET status='done', finished_at=:f, sim_version=:v WHERE id=:i"
                ),
                {"f": datetime.now(UTC), "v": report.sim_version, "i": run_id},
            )
        if eval_url:
            _store_ground_truth(eval_url, seeds, n_users)
    except Exception:
        log.exception("evaluation failed")
        with db.begin() as c:
            c.execute(
                text("UPDATE eval_runs SET status='failed', finished_at=:f WHERE id=:i"),
                {"f": datetime.now(UTC), "i": run_id},
            )


def _store_ground_truth(url: str, seeds: list[int], n_users: int) -> None:
    """Persist labels through the evaluator role; the API role cannot even read them."""
    eng = create_engine(url)
    with eng.begin() as c:
        for seed in seeds:
            for ep in cached_sim(seed, 14, n_users).truth.episodes:
                c.execute(
                    text(
                        "INSERT INTO lab.ground_truth VALUES (:e,:t,:v,:k,:s,:n,:d) "
                        "ON CONFLICT DO NOTHING"
                    ),
                    {
                        "e": ep.episode_id,
                        "t": ep.scenario_type,
                        "v": ep.variant,
                        "k": ep.entity_key,
                        "s": datetime.fromtimestamp(ep.start_ts, UTC),
                        "n": datetime.fromtimestamp(ep.end_ts, UTC),
                        "d": ep.seed,
                    },
                )
                c.execute(
                    text(
                        "INSERT INTO lab.ground_truth_events VALUES (:e,:v) ON CONFLICT DO NOTHING"
                    ),
                    [{"e": ep.episode_id, "v": i} for i in ep.event_ids],
                )
    eng.dispose()
