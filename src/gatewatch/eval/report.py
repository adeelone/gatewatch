from __future__ import annotations

from gatewatch.eval.runner import EvalReport


def _p(x: float | None) -> str:
    return "n/a" if x is None else f"{x:.2f}"


def _t(x: float | None) -> str:
    return "n/a" if x is None else f"{x:.0f}"


def to_markdown(r: EvalReport) -> str:
    head = (
        f"Seeds: {r.seed_set} ({r.seeds[0]}-{r.seeds[-1]}, {len(r.seeds)} runs of 14 simulated "
        f"days). Simulator {r.sim_version}, commit {r.git_sha}.\n"
        "All data is simulated.\n\n"
    )
    cols = (
        "| Rule | Episodes | Precision | Recall | Evasion recall | False alerts/day "
        "| TTD p50 (s) | TTD p95 (s) | Cross-fires |\n|---|---|---|---|---|---|---|---|---|\n"
    )
    rows = "".join(
        f"| {x.rule_id} | {x.episodes} | {_p(x.precision)} | {_p(x.recall)} | "
        f"{_p(x.evasion_recall)} | {x.fp_per_day:.2f} | {_t(x.ttd_p50_s)} | {_t(x.ttd_p95_s)} | "
        f"{x.crossfire} |\n"
        for x in r.results
    )
    by_variant = (
        "\nRecall by variant (fast is what the rule was built for; slow and spread are "
        "evasions):\n\n| Rule | fast | slow | spread |\n|---|---|---|---|\n"
        + "".join(
            f"| {x.rule_id} | {_p(x.recall_by_variant.get('fast'))} | "
            f"{_p(x.recall_by_variant.get('slow'))} | {_p(x.recall_by_variant.get('spread'))} |\n"
            for x in r.results
        )
    )
    return head + cols + rows + by_variant
