from gatewatch.models import Event
from tests.helpers import make, run

RULE = "mfa_fatigue"


def prompts(n: int, gap: float = 30, outcome: str = "denied", start: float = 0) -> list[Event]:
    return [
        make(start + i * gap, event_type="mfa_challenge", outcome=outcome, mfa_method="push")
        for i in range(n)
    ]


def test_fires_on_attack() -> None:
    alerts = run(RULE, prompts(8))
    assert alerts and alerts[0].attack_id == "T1621"
    assert alerts[0].severity == 3


def test_quiet_on_a_normal_user() -> None:
    # one mistyped prompt, then an approval
    events = prompts(1) + [make(20, event_type="mfa_challenge", outcome="approved")]
    assert run(RULE, events) == []


def test_boundary_prompt_count() -> None:
    assert run(RULE, prompts(4)) == []
    assert run(RULE, prompts(5)) != []


def test_boundary_window() -> None:
    assert run(RULE, prompts(5, gap=149.9)) != []  # span 599.6 s
    assert run(RULE, prompts(5, gap=150)) == []  # span exactly 600 s


def test_unanswered_prompts_count() -> None:
    assert run(RULE, prompts(5, outcome="timeout")) != []


def test_approval_after_burst_is_critical() -> None:
    events = prompts(6) + [make(200, event_type="mfa_challenge", outcome="approved")]
    alerts = run(RULE, events)
    assert max(a.severity for a in alerts) == 4


def test_escalation_can_be_disabled() -> None:
    events = prompts(6) + [make(200, event_type="mfa_challenge", outcome="approved")]
    assert max(a.severity for a in run(RULE, events, escalate_on_approval=False)) == 3


def test_evasion_paced_under_threshold_is_missed() -> None:
    """Known gap: one prompt every 3 minutes never reaches 5 inside 10 minutes."""
    assert run(RULE, prompts(12, gap=180)) == []
