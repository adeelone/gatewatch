from gatewatch.models import Event
from tests.helpers import make, run

RULE = "password_spraying"


def spray(
    accounts: int,
    fails_each: int = 1,
    span: float = 1800,
    ip: str = "198.51.100.7",
    sequential: bool = False,
) -> list[Event]:
    """`sequential` puts all of an account's failures together (forgotten-password style)."""
    n = accounts * fails_each
    return [
        make(
            span * i / max(n - 1, 1),
            user_key=f"u{i // fails_each if sequential else i % accounts}",
            src_ip=ip,
        )
        for i in range(n)
    ]


def test_fires_on_attack() -> None:
    alerts = run(RULE, spray(25, 2))
    assert alerts and alerts[0].attack_id == "T1110.003"


def test_quiet_on_normal_traffic() -> None:
    # a few forgotten-password bursts: many failures but only on a handful of accounts
    events = [make(i * 60, user_key=f"u{i % 4}") for i in range(12)]
    assert run(RULE, events) == []


def test_boundary_accounts() -> None:
    assert run(RULE, spray(9)) == []
    assert run(RULE, spray(10)) != []


def test_boundary_failures_per_account() -> None:
    # 4 failures per account is a forgotten-password pattern, not spraying
    assert run(RULE, spray(12, 4, sequential=True)) == []
    assert run(RULE, spray(12, 3, sequential=True)) != []


def test_boundary_window() -> None:
    assert run(RULE, spray(10, span=3599)) != []
    assert run(RULE, spray(10, span=3600)) == []


def test_groups_by_slash24() -> None:
    events = [make(i * 60, user_key=f"u{i}", src_ip=f"203.0.113.{i + 1}") for i in range(12)]
    alerts = run(RULE, events)
    assert alerts and alerts[0].entity_key == "net:203.0.113.0/24"


def test_evasion_slower_than_window_is_missed() -> None:
    """Known gap: one account every 7 minutes never accumulates 10 inside an hour."""
    events = [make(i * 420, user_key=f"u{i}") for i in range(30)]
    assert run(RULE, events) == []


def test_evasion_many_slash24s_is_missed() -> None:
    """Known gap: one guess per /24 range stays under every per-network threshold."""
    events = [make(i * 30, user_key=f"u{i}", src_ip=f"10.{i}.0.1") for i in range(40)]
    assert run(RULE, events) == []
