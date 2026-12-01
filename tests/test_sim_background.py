import hashlib
from collections import Counter

from gatewatch.models import EventType, Outcome
from gatewatch.sim import simulate
from gatewatch.sim.background import OFFICE_IP


def digest(seed: int) -> str:
    r = simulate(seed, days=14, n_users=120)
    h = hashlib.sha256()
    for e in r.events:
        h.update(e.model_dump_json().encode())
    return h.hexdigest()


def test_same_seed_is_byte_identical() -> None:
    assert digest(7) == digest(7)


def test_different_seeds_differ() -> None:
    assert digest(7) != digest(8)


def test_events_sorted_and_ids_unique() -> None:
    ev = simulate(3, days=14, n_users=100).events
    assert [e.ts for e in ev] == sorted(e.ts for e in ev)
    assert len({e.id for e in ev}) == len(ev)


def test_no_raw_usernames_in_events() -> None:
    ev = simulate(3, days=3, n_users=60).events
    assert all(len(e.user_key) == 64 and "user0" not in e.user_key for e in ev)


def test_hard_negatives_are_present() -> None:
    ev = simulate(11, days=14, n_users=500).events
    office = {e.user_key for e in ev if e.src_ip == OFFICE_IP}
    assert len(office) >= 35  # a shared IP used by many users
    kinds = Counter((e.event_type, e.outcome) for e in ev)
    assert kinds[(EventType.LOGIN_ATTEMPT, Outcome.FAILURE)] > 0
    assert kinds[(EventType.MFA_CHALLENGE, Outcome.TIMEOUT)] > 0  # flaky phone apps
    assert kinds[(EventType.MFA_CHANGE, Outcome.SUCCESS)] > 0  # phone replacements
    assert any(e.asn in range(4_200_099_001, 4_200_099_005) for e in ev)  # VPN traffic


def test_typo_rate_is_about_three_percent() -> None:
    ev = simulate(5, days=14, n_users=500).events
    sessions = [
        e for e in ev if e.event_type is EventType.LOGIN_ATTEMPT and e.outcome is Outcome.SUCCESS
    ]
    typos = [e for e in ev if e.reason == "typo"]
    assert 0.02 < len(typos) / len(sessions) < 0.04
