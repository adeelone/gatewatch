from gatewatch.engine import Alert, Severity
from gatewatch.eval.runner import evaluate
from gatewatch.eval.scoring import percentile, score_seed
from gatewatch.sim.labels import Episode, GroundTruth


def alert(rule: str, entity: str, t: float, evidence: tuple[str, ...] = ()) -> Alert:
    return Alert(rule, 1, Severity.MEDIUM, "T0", entity, t, t, f"{rule}:{entity}:{t}", evidence)


def ep(eid: str, rule: str, variant: str, entity: str, start: float, end: float, ids=("x1",)):  # type: ignore[no-untyped-def]
    return Episode(eid, rule, variant, entity, start, end, 1, tuple(ids))


TRUTH = GroundTruth(
    [
        ep("a", "r1", "fast", "u1", 1000, 1100),
        ep("b", "r1", "slow", "u2", 5000, 5100),
        ep("c", "r2", "fast", "u3", 9000, 9100, ids=("z1", "z2")),
    ]
)


def test_caught_missed_fp_and_ttd() -> None:
    alerts = [
        alert("r1", "u1", 1030),  # catches episode a, 30 s after it started
        alert("r1", "u9", 3000),  # matches nothing: false positive
    ]
    t = score_seed(alerts, TRUTH, ["r1"], days=14)["r1"]
    assert (t.episodes, t.caught, t.tp_alerts, t.fp_alerts) == (2, 1, 1, 1)
    assert t.ttds == [30]
    assert (t.evasion_episodes, t.evasion_caught) == (1, 0)  # slow variant was missed


def test_grace_period_is_ten_minutes_after_end() -> None:
    late_ok = score_seed([alert("r1", "u1", 1100 + 600)], TRUTH, ["r1"], 14)["r1"]
    too_late = score_seed([alert("r1", "u1", 1100 + 601)], TRUTH, ["r1"], 14)["r1"]
    assert late_ok.caught == 1 and too_late.caught == 0 and too_late.fp_alerts == 1


def test_evidence_overlap_matches_a_different_entity_key() -> None:
    a = alert("r2", "asn:5", 9050, evidence=("z2",))
    assert score_seed([a], TRUTH, ["r2"], 14)["r2"].caught == 1


def test_alert_on_another_rules_attack_is_a_crossfire_not_a_false_positive() -> None:
    t = score_seed([alert("r1", "u3", 9050)], TRUTH, ["r1"], 14)["r1"]
    assert (t.crossfire_alerts, t.fp_alerts, t.tp_alerts) == (1, 0, 0)


def test_percentile_nearest_rank() -> None:
    assert percentile([], 0.5) is None
    assert percentile([10, 20, 30, 40], 0.5) == 20
    assert percentile([10, 20, 30, 40], 0.95) == 40


def test_evaluation_is_deterministic_and_includes_baseline() -> None:
    kw = dict(seeds=[1, 2], seed_set="t", days=14, n_users=120)
    a, b = evaluate(**kw), evaluate(**kw)  # type: ignore[arg-type]
    assert a.results == b.results
    assert "naive_baseline" in {r.rule_id for r in a.results}
    assert {r.rule_id for r in a.results} >= {
        "credential_stuffing",
        "password_spraying",
        "impossible_travel",
        "takeover_export",
        "mfa_fatigue",
    }
