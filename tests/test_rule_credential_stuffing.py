from gatewatch.models import Event
from tests.helpers import make, run

RULE = "credential_stuffing"


def burst(n: int, accounts: int, span: float = 60, ip: str = "198.51.100.7") -> list[Event]:
    return [
        make(span * i / max(n - 1, 1), user_key=f"u{i % accounts}", src_ip=ip) for i in range(n)
    ]


def test_fires_on_attack() -> None:
    alerts = run(RULE, burst(40, 30))
    assert alerts and alerts[0].attack_id == "T1110.004"
    assert alerts[0].entity_key == "ip:198.51.100.7"
    assert len(alerts[0].evidence) >= 2


def test_quiet_on_normal_typos_and_shared_office() -> None:
    # 40 office users, a handful of typo failures spread over the morning
    events = [make(i * 90, user_key=f"u{i}", outcome="success") for i in range(40)]
    events += [make(i * 400, user_key=f"u{i}") for i in range(4)]
    assert run(RULE, events) == []


def test_boundary_failures() -> None:
    assert run(RULE, burst(19, 19)) == []  # one below min_failures
    assert run(RULE, burst(20, 15)) != []  # exactly at both thresholds


def test_boundary_accounts() -> None:
    assert run(RULE, burst(40, 14)) == []  # plenty of failures, one account short


def test_boundary_window() -> None:
    # 20 failures whose first-to-last span is just inside / exactly at the window
    inside = [make(i * 299 / 19, user_key=f"u{i}") for i in range(20)]
    assert run(RULE, inside, group_by_asn=False) != []
    at_edge = [make(i * 300 / 19, user_key=f"u{i}") for i in range(20)]
    assert run(RULE, at_edge, group_by_asn=False) == []


def test_evasion_spread_over_five_ips_is_missed() -> None:
    """Known gap: 40 failures split across 5 IPs stays under the per-IP threshold."""
    events = [make(i * 1.5, user_key=f"u{i}", src_ip=f"192.0.2.{i % 5}") for i in range(40)]
    assert run(RULE, events) == []


def test_success_after_burst_escalates_to_high() -> None:
    events = burst(30, 30) + [make(120, user_key="u0", outcome="success")]
    alerts = run(RULE, events)
    assert max(a.severity for a in alerts) == 3  # HIGH
    assert len({a.dedup_key for a in alerts}) == 2
