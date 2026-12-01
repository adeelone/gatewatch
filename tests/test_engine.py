from datetime import UTC, datetime, timedelta

from gatewatch.engine import Detection, DictStore, Engine, Severity, StateStore
from gatewatch.models import Event

T0 = datetime(2026, 1, 1, tzinfo=UTC)


def ev(i: int, secs: float = 0) -> Event:
    return Event(
        id=f"e{i}",
        ts=T0 + timedelta(seconds=secs),
        user_key="u",
        src_ip="1.1.1.1",
        event_type="login_attempt",
        outcome="failure",
    )


class FireAlways:
    id = "fake"
    version = 3
    attack_id = "T0000"

    def __init__(self, sev: Severity = Severity.MEDIUM) -> None:
        self.sev = sev

    def evaluate(self, store: StateStore, event: Event) -> list[Detection]:
        return [Detection("ent", self.sev, event.epoch, event.epoch, (event.id,))]


def test_alert_carries_rule_metadata_and_evidence() -> None:
    (a,) = Engine([FireAlways()], DictStore()).process(ev(1))
    assert (a.rule_id, a.rule_version, a.attack_id) == ("fake", 3, "T0000")
    assert a.evidence == ("e1",)
    assert a.status == "open"


def test_cooldown_dedups_in_event_time() -> None:
    eng = Engine([FireAlways()], DictStore(), cooldown_s=60)
    assert len(eng.process(ev(1, 0))) == 1
    assert eng.process(ev(2, 59)) == []
    assert len(eng.process(ev(3, 120))) == 1  # cooldown measured from last detection


def test_escalation_bypasses_cooldown_with_distinct_dedup_key() -> None:
    store = DictStore()
    low = Engine([FireAlways(Severity.MEDIUM)], store, cooldown_s=600)
    high = Engine([FireAlways(Severity.HIGH)], store, cooldown_s=600)
    (a,) = low.process(ev(1, 0))
    (b,) = high.process(ev(2, 10))
    assert a.dedup_key != b.dedup_key
    assert high.process(ev(3, 20)) == []


def test_repeat_detection_for_same_entity_is_suppressed() -> None:
    eng = Engine([FireAlways()], DictStore(), cooldown_s=600)
    assert len(eng.process(ev(1, 0))) == 1
    assert eng.process(ev(2, 1)) == []


def test_refire_after_cooldown_gets_a_new_dedup_key() -> None:
    """A continuing attack re-alerts after the cooldown; the unique key must not collide."""
    eng = Engine([FireAlways()], DictStore(), cooldown_s=60)
    (a,) = eng.process(ev(1, 0))
    (b,) = eng.process(ev(2, 120))
    assert a.dedup_key != b.dedup_key
