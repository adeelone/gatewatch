import time
from collections import Counter

import pytest
from sqlalchemy import text

from gatewatch.engine import DictStore, Engine
from gatewatch.rules.registry import load_rules
from gatewatch.sim import simulate
from tests.service.conftest import Api


def wire(events):  # type: ignore[no-untyped-def]
    """Simulated events as the API expects them: a username instead of a hashed key."""
    out = []
    for e in events:
        d = e.model_dump(mode="json", exclude={"user_key"})
        d["username"] = e.user_key
        out.append(d)
    return out


def post_all(api: Api, events) -> None:  # type: ignore[no-untyped-def]
    rows = wire(events)
    for i in range(0, len(rows), 500):
        r = api.client.post("/v1/events", json=rows[i : i + 500], headers=api.h("ingest"))
        assert r.status_code == 202, r.text


def test_simulated_run_through_the_api_matches_the_in_memory_engine(api: Api) -> None:
    """Post a simulated run, let the worker score it, read the alerts back."""
    sim = simulate(1, days=14, n_users=150)
    post_all(api, sim.events)
    assert api.worker().drain() == len(sim.events)

    direct = Engine(load_rules(), DictStore())
    expected = Counter()
    for ev in sim.events:
        for a in direct.process(ev):
            expected[(a.rule_id, a.severity.name.lower())] += 1

    got = Counter()
    offset = 0
    while True:
        r = api.client.get(f"/v1/alerts?limit=200&offset={offset}", headers=api.h("read"))
        items = r.json()["items"]
        got.update((a["rule_id"], a["severity"]) for a in items)
        offset += 200
        if offset >= r.json()["total"]:
            break
    assert got == expected and sum(got.values()) > 0


def seed_attack(api: Api) -> int:
    """Post a credential-stuffing burst and return one alert id."""
    sim = simulate(3, days=14, n_users=200)
    ep = next(
        e
        for e in sim.truth.episodes
        if e.scenario_type == "credential_stuffing" and e.variant == "fast"
    )
    ids = set(ep.event_ids)
    post_all(api, [e for e in sim.events if e.id in ids])
    api.worker().drain()
    items = api.client.get("/v1/alerts?rule=credential_stuffing", headers=api.h("read")).json()
    return int(items["items"][0]["id"])


def test_alert_detail_has_evidence_in_time_order(api: Api) -> None:
    aid = seed_attack(api)
    d = api.client.get(f"/v1/alerts/{aid}", headers=api.h("read")).json()
    ts = [e["ts"] for e in d["evidence"]]
    assert d["evidence"] and ts == sorted(ts)
    assert d["attack_id"] == "T1110.004" and not any(e["purged"] for e in d["evidence"])


def test_filters_and_pagination(api: Api) -> None:
    seed_attack(api)
    h = api.h("read")
    all_ = api.client.get("/v1/alerts", headers=h).json()
    assert all_["total"] >= 1
    assert api.client.get("/v1/alerts?severity=critical", headers=h).json()["total"] == 0
    assert api.client.get("/v1/alerts?status=closed", headers=h).json()["total"] == 0
    assert api.client.get("/v1/alerts?rule=nope", headers=h).json()["total"] == 0
    one = api.client.get("/v1/alerts?limit=1&offset=0", headers=h).json()
    assert len(one["items"]) == 1 and one["total"] == all_["total"]
    assert api.client.get("/v1/alerts?since=2999-01-01T00:00:00Z", headers=h).json()["total"] == 0


def test_triage_transitions(api: Api) -> None:
    aid = seed_attack(api)
    t = api.h("triage")
    url = f"/v1/alerts/{aid}"
    assert api.client.patch(url, json={"status": "acked"}, headers=t).status_code == 200
    assert api.client.patch(url, json={"status": "closed"}, headers=t).status_code == 200
    assert api.client.patch(url, json={"status": "acked"}, headers=t).status_code == 409
    assert api.client.patch(url, json={"status": "open"}, headers=t).status_code == 422
    assert api.client.patch(url, json={"status": "acked", "x": 1}, headers=t).status_code == 422
    assert (
        api.client.patch("/v1/alerts/99999", json={"status": "acked"}, headers=t).status_code == 404
    )


def test_unknown_alert_is_404(api: Api) -> None:
    assert api.client.get("/v1/alerts/424242", headers=api.h("read")).status_code == 404


def test_rules_endpoint_lists_versions_and_params(api: Api) -> None:
    items = api.client.get("/v1/rules", headers=api.h("read")).json()["items"]
    by_id = {r["id"]: r for r in items}
    assert set(by_id) == {
        "credential_stuffing",
        "password_spraying",
        "impossible_travel",
        "takeover_export",
        "mfa_fatigue",
    }
    assert (
        by_id["mfa_fatigue"]["params"]["min_prompts"] >= 5 and by_id["mfa_fatigue"]["version"] >= 1
    )


def test_eval_run_end_to_end(api: Api) -> None:
    r = api.client.post("/v1/eval/runs", json={"seed_set": "smoke"}, headers=api.h("admin"))
    assert r.status_code == 202
    run_id = r.json()["id"]
    for _ in range(100):
        d = api.client.get(f"/v1/eval/runs/{run_id}", headers=api.h("admin")).json()
        if d["status"] != "running":
            break
        time.sleep(0.2)
    assert d["status"] == "done" and d["sim_version"] and d["git_sha"]
    assert {x["rule_id"] for x in d["results"]} >= {"credential_stuffing", "mfa_fatigue"}
    with api.admin_engine().connect() as c:  # the evaluator role stored the labels
        assert c.execute(text("SELECT count(*) FROM lab.ground_truth")).scalar_one() == 30
    assert (
        api.client.post(
            "/v1/eval/runs", json={"seed_set": "bad"}, headers=api.h("admin")
        ).status_code
        == 422
    )


def test_health_ready_and_metrics(api: Api) -> None:
    assert api.client.get("/healthz").json() == {"status": "ok"}
    assert api.client.get("/readyz").json() == {"status": "ready"}
    seed_attack(api)
    m = api.client.get("/metrics").text
    assert "gatewatch_queue_depth 0.0" in m
    assert 'gatewatch_alerts_total{rule="credential_stuffing"}' in m
    assert "gatewatch_ingested_events_total" in m and "gatewatch_engine_lag_seconds" in m


def test_security_headers_and_cors(api: Api) -> None:
    r = api.client.get("/healthz", headers={"Origin": "http://localhost:5173"})
    assert r.headers["content-security-policy"].startswith("default-src 'none'")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["access-control-allow-origin"] == "http://localhost:5173"
    evil = api.client.get("/healthz", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in evil.headers


@pytest.mark.parametrize("n", [1, 2])
def test_single_event_and_batch_are_accepted(api: Api, n: int) -> None:
    ev = wire(simulate(2, days=14, n_users=60).events[:n])
    body = ev[0] if n == 1 else ev
    r = api.client.post("/v1/events", json=body, headers=api.h("ingest"))
    assert r.status_code == 202 and r.json() == {"accepted": n}


def test_demo_replay_raises_a_fresh_alert_each_time(api: Api) -> None:
    for _ in range(2):
        r = api.client.post("/v1/demo/replay", headers=api.h("admin"))
        assert r.status_code == 202 and r.json()["accepted"] > 20
        api.worker().drain()
    items = api.client.get("/v1/alerts?rule=credential_stuffing", headers=api.h("read")).json()
    assert len({a["entity_key"] for a in items["items"]}) >= 2  # a new attacker each click


def test_latest_eval_run(api: Api) -> None:
    assert api.client.get("/v1/eval/runs/latest", headers=api.h("admin")).status_code == 404
    api.client.post("/v1/eval/runs", json={"seed_set": "smoke"}, headers=api.h("admin"))
    d = api.client.get("/v1/eval/runs/latest", headers=api.h("admin")).json()
    assert d["status"] == "done" and len(d["results"]) >= 5
