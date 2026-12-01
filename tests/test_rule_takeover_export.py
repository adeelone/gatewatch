from gatewatch.models import Event
from tests.helpers import make, run

RULE = "takeover_export"
MB = 1024 * 1024


def history() -> list[Event]:
    """Four normal logins from the user's usual laptop in the US."""
    return [
        make(-86400 + i * 3600, outcome="success", device_id="laptop", country="US")
        for i in range(4)
    ]


def attack(
    change_at: float = 600, export_at: float = 1200, mb: int = 200, **login_kw: str
) -> list[Event]:
    kw = {"device_id": "evil", "country": "RO", **login_kw}
    return [
        make(0, outcome="success", **kw),
        make(change_at, event_type="password_change", outcome="success"),
        make(export_at, event_type="data_export", outcome="success", bytes_out=mb * MB),
    ]


def test_fires_on_attack() -> None:
    alerts = run(RULE, history() + attack())
    assert len(alerts) == 1 and alerts[0].severity == 4
    assert len(alerts[0].evidence) == 3


def test_quiet_on_normal_traffic() -> None:
    events = history() + [
        make(0, event_type="password_change", outcome="success"),
        make(60, event_type="data_export", outcome="success", bytes_out=5 * MB),
    ]
    assert run(RULE, events) == []


def test_quiet_without_the_full_sequence() -> None:
    assert run(RULE, history() + attack()[:2]) == []  # no export
    no_change = [attack()[0], attack()[2]]
    assert run(RULE, history() + no_change) == []  # export without credential change


def test_boundary_export_size() -> None:
    assert run(RULE, history() + attack(mb=49)) == []
    assert run(RULE, history() + attack(mb=50)) != []  # exactly 50 MB fires


def test_boundary_change_window() -> None:
    assert run(RULE, history() + attack(change_at=1800, export_at=2000)) != []
    assert run(RULE, history() + attack(change_at=1801, export_at=2000)) == []


def test_boundary_export_window() -> None:
    assert run(RULE, history() + attack(change_at=600, export_at=4200)) != []
    assert run(RULE, history() + attack(change_at=600, export_at=4201)) == []


def test_new_country_alone_also_starts_sequence() -> None:
    events = history() + attack(device_id="laptop")  # known device, new country
    assert run(RULE, events) != []


def test_no_alert_before_enough_history() -> None:
    assert run(RULE, attack()) == []


def test_evasion_attacker_who_waits_is_missed() -> None:
    """Known gap: waiting past the windows resets the sequence."""
    assert run(RULE, history() + attack(change_at=3 * 3600, export_at=3 * 3600 + 600)) == []


def test_known_false_positive_phone_replacement_with_big_export() -> None:
    """Known gap: a real user who replaces a phone, changes MFA and exports looks identical."""
    assert run(RULE, history() + attack(device_id="new-phone", country="US")) != []
