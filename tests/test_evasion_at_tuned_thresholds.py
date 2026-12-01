"""Every rule has a blind spot just beyond whatever threshold it ships with.

These tests read the thresholds from the rule YAML files and build traffic that sits just
under them. They exist because the simulator's own "slow" and "spread" attacks turned out to
be catchable at the tuned thresholds: the tuner could see them. A real attacker who knows
(or probes for) the thresholds is not so obliging. Each test also checks that traffic
exactly at the threshold fires, so the evasion is not an artifact of broken test data.
"""

from gatewatch.rules.registry import load_specs
from tests.helpers import MB, make, run_tuned

SPECS = load_specs()


def p(rule: str) -> dict:  # type: ignore[type-arg]
    return SPECS[rule].params


def test_stuffing_split_just_under_the_per_ip_threshold() -> None:
    q = p("credential_stuffing")
    n = q["min_failures"]

    def attack(per_ip: int, ips: int) -> list:  # type: ignore[type-arg]
        return [
            make(i * 2.0, user_key=f"u{i}-{k}", src_ip=f"192.0.2.{k + 10}", asn=k + 1)
            for k in range(ips)
            for i in range(per_ip)
        ]

    assert run_tuned("credential_stuffing", attack(n, 1)) != []
    assert run_tuned("credential_stuffing", attack(n - 1, 3)) == []


def test_spraying_split_across_networks_just_under_the_threshold() -> None:
    n = p("password_spraying")["min_accounts"]

    def attack(per_net: int, nets: int) -> list:  # type: ignore[type-arg]
        return [
            make(i * 60.0, user_key=f"u{i}-{k}", src_ip=f"10.{k}.0.5")
            for k in range(nets)
            for i in range(per_net)
        ]

    assert run_tuned("password_spraying", attack(n, 1)) != []
    assert run_tuned("password_spraying", attack(n - 1, 4)) == []


def test_impossible_travel_through_an_allowlisted_vpn_is_invisible() -> None:
    vpn = p("impossible_travel")["ignore_asns"]
    assert vpn, "tuning chose an allowlist"
    nyc = {"lat": 40.71, "lon": -74.0, "country": "US"}
    lon = {"lat": 51.51, "lon": -0.13, "country": "GB"}
    plain = [
        make(0, outcome="success", **nyc),
        make(1800, outcome="success", src_ip="203.0.113.9", **lon),
    ]
    assert run_tuned("impossible_travel", plain) != []
    via_vpn = [plain[0], make(1800, outcome="success", src_ip="203.0.113.9", asn=vpn[0], **lon)]
    assert run_tuned("impossible_travel", via_vpn) == []


def test_impossible_travel_just_under_the_speed_threshold() -> None:
    speed = p("impossible_travel")["min_speed_kmh"]
    nyc = {"lat": 40.71, "lon": -74.0, "country": "US"}
    lon = {"lat": 51.51, "lon": -0.13, "country": "GB"}  # ~5570 km away

    def pair(kmh: float) -> list:  # type: ignore[type-arg]
        return [
            make(0, outcome="success", **nyc),
            make(5570 / kmh * 3600, outcome="success", src_ip="203.0.113.9", **lon),
        ]

    assert run_tuned("impossible_travel", pair(speed * 1.05)) != []
    # faster than any aircraft (>900 km/h) but under the tuned threshold: not flagged
    assert 900 < speed * 0.95
    assert run_tuned("impossible_travel", pair(speed * 0.95)) == []


def test_mfa_prompts_just_under_the_count_threshold() -> None:
    q = p("mfa_fatigue")
    span = q["window_seconds"] * 0.9

    def prompts(n: int) -> list:  # type: ignore[type-arg]
        return [
            make(span * i / max(n - 1, 1), event_type="mfa_challenge", outcome="denied")
            for i in range(n)
        ]

    assert run_tuned("mfa_fatigue", prompts(q["min_prompts"])) != []
    assert run_tuned("mfa_fatigue", prompts(q["min_prompts"] - 1)) == []


def test_takeover_export_just_under_the_size_threshold() -> None:
    q = p("takeover_export")
    hist = [
        make(-86400 + i * 3600, outcome="success", device_id="laptop", country="US")
        for i in range(4)
    ]

    def attack(nbytes: int) -> list:  # type: ignore[type-arg]
        return hist + [
            make(0, outcome="success", device_id="evil", country="RO"),
            make(300, event_type="password_change", outcome="success"),
            make(600, event_type="data_export", outcome="success", bytes_out=nbytes),
        ]

    assert run_tuned("takeover_export", attack(q["min_export_bytes"])) != []
    assert run_tuned("takeover_export", attack(q["min_export_bytes"] - 1 * MB)) == []
