from collections import Counter

from gatewatch.sim import simulate
from gatewatch.sim.attacks import VARIANTS


def test_three_episodes_per_rule_with_expected_variants() -> None:
    r = simulate(2, days=14, n_users=200)
    by_rule: dict[str, list[str]] = {}
    for ep in r.truth.episodes:
        by_rule.setdefault(ep.scenario_type, []).append(ep.variant)
    assert by_rule == VARIANTS


def test_episode_events_exist_and_fit_the_episode_window() -> None:
    r = simulate(4, days=14, n_users=200)
    ev = {e.id: e for e in r.events}
    for ep in r.truth.episodes:
        assert ep.event_ids and ep.start_ts < ep.end_ts
        for eid in ep.event_ids:
            assert ep.start_ts <= ev[eid].epoch <= ep.end_ts


def test_labels_are_not_in_events() -> None:
    r = simulate(4, days=14, n_users=200)
    fields = set(r.events[0].model_dump())
    assert not {"label", "is_attack", "episode_id", "scenario"} & fields


def test_episodes_do_not_share_events() -> None:
    r = simulate(6, days=14, n_users=200)
    counts = Counter(i for ep in r.truth.episodes for i in ep.event_ids)
    assert max(counts.values()) == 1


def test_spread_variants_use_five_ips() -> None:
    r = simulate(9, days=14, n_users=200)
    ev = {e.id: e for e in r.events}
    for ep in r.truth.episodes:
        ips = {ev[i].src_ip for i in ep.event_ids}
        assert len(ips) == (5 if ep.variant == "spread" else 1) or ep.scenario_type in {
            "impossible_travel",
            "takeover_export",
            "mfa_fatigue",
        }


def test_engine_and_rules_never_import_ground_truth() -> None:
    """Architecture guard: detectors must not be able to read labels."""
    from pathlib import Path

    root = Path(__file__).parent.parent / "src" / "gatewatch"
    for pkg in ("engine", "rules"):
        for p in (root / pkg).glob("*.py"):
            assert "gatewatch.sim" not in p.read_text(), p
