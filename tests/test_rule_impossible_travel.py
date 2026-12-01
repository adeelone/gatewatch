from tests.helpers import make, run

RULE = "impossible_travel"
NYC = {"lat": 40.71, "lon": -74.0, "country": "US"}
BOS = {"lat": 42.36, "lon": -71.06, "country": "US"}  # ~300 km from NYC
LON = {"lat": 51.51, "lon": -0.13, "country": "GB"}  # ~5570 km from NYC


def login(t: float, geo: dict[str, object], ip: str = "198.51.100.7", **kw: object):  # type: ignore[no-untyped-def]
    return make(t, outcome="success", src_ip=ip, **geo, **kw)


def test_fires_on_attack() -> None:
    alerts = run(RULE, [login(0, NYC), login(3600, LON, ip="203.0.113.9")])
    assert len(alerts) == 1 and alerts[0].attack_id == "T1078"
    assert len(alerts[0].evidence) == 2


def test_quiet_on_real_travel() -> None:
    # NYC -> London takes at least ~8 hours by plane
    assert run(RULE, [login(0, NYC), login(9 * 3600, LON, ip="203.0.113.9")]) == []


def test_quiet_on_nearby_cities() -> None:
    assert run(RULE, [login(0, NYC), login(60, BOS, ip="203.0.113.9")]) == []


def test_boundary_speed() -> None:
    # NYC->LON ~5570 km: at 6.2 h the implied speed is ~898 km/h (quiet); at 6.0 h ~928 (fires)
    assert run(RULE, [login(0, NYC), login(6.2 * 3600, LON, ip="203.0.113.9")]) == []
    assert run(RULE, [login(0, NYC), login(6.0 * 3600, LON, ip="203.0.113.9")]) != []


def test_boundary_distance() -> None:
    near = {"lat": 40.71, "lon": -74.0 + 6.0, "country": "US"}  # ~506 km east -> just over 500
    barely = {"lat": 40.71, "lon": -74.0 + 5.9, "country": "US"}  # ~497 km -> under
    assert run(RULE, [login(0, NYC), login(60, near, ip="203.0.113.9")]) != []
    assert run(RULE, [login(0, NYC), login(60, barely, ip="203.0.113.9")]) == []


def test_sensitive_action_from_second_session_escalates() -> None:
    export = make(3700, event_type="data_export", outcome="success", src_ip="203.0.113.9")
    alerts = run(RULE, [login(0, NYC), login(3600, LON, ip="203.0.113.9"), export])
    assert max(a.severity for a in alerts) == 3
    assert export.id in alerts[-1].evidence


def test_ignore_asns_allowlist() -> None:
    events = [login(0, NYC), login(3600, LON, ip="203.0.113.9", asn=64500)]
    assert run(RULE, events, ignore_asns=[64500]) == []


def test_evasion_attacker_in_victims_city_is_missed() -> None:
    """Known gap: an attacker logging in from near the victim's usual location looks normal."""
    assert run(RULE, [login(0, NYC), login(3600, BOS, ip="203.0.113.9")]) == []
