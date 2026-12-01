"""Attack episodes: 3 per rule per run, each with ground-truth labels.

Variants: "fast" is what the rule is designed for; "slow" and "spread" are deliberate
evasions (pacing under the window, splitting across IPs, blending in near the victim).
"""

from __future__ import annotations

import random

from gatewatch.models import EventType, Outcome
from gatewatch.sim.background import DAY, MB, Builder, Ctx, User, _home_ctx, km_between
from gatewatch.sim.cities import ATTACKER_CITIES, CITIES, HOSTING_ASN_BASE
from gatewatch.sim.labels import Episode, GroundTruth

LOGIN = EventType.LOGIN_ATTEMPT
FAIL, OK = Outcome.FAILURE, Outcome.SUCCESS

# per rule: the variant of each of its three episodes
VARIANTS = {
    "credential_stuffing": ["fast", "slow", "spread"],
    "password_spraying": ["fast", "slow", "spread"],
    "impossible_travel": ["fast", "slow", "fast"],
    "takeover_export": ["fast", "slow", "fast"],
    "mfa_fatigue": ["fast", "slow", "fast"],
}


class _Rec:
    """Emits attacker events and remembers which ids and times belong to the episode."""

    def __init__(self, b: Builder) -> None:
        self.b = b
        self.ids: list[str] = []
        self.times: list[float] = []

    def emit(self, t: float, key: str, ctx: Ctx, et: EventType, oc: Outcome, **kw: object) -> None:
        self.ids.append(self.b.emit(t, key, ctx, et, oc, **kw))
        self.times.append(t)


class _Attackers:
    """Hands out attacker contexts, each IP in its own /24."""

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        self.n = 0

    def ctx(self, city_idx: int | None = None, asn: int | None = None, ua: str = "python") -> Ctx:
        self.n += 1
        city = ATTACKER_CITIES[self.rng.randrange(len(ATTACKER_CITIES))]
        if city_idx is not None:
            city = CITIES[city_idx]
        ip = f"198.18.{self.n}.{self.rng.randrange(2, 250)}"
        return Ctx(
            ip,
            asn if asn is not None else HOSTING_ASN_BASE + self.n,
            city.country,
            city.lat,
            city.lon,
            f"attacker-{self.n}",
            ua,
        )


def inject_attacks(
    b: Builder, rng: random.Random, users: list[User], days: int, truth: GroundTruth
) -> None:
    att = _Attackers(rng)
    makers = {
        "credential_stuffing": _stuffing,
        "password_spraying": _spraying,
        "impossible_travel": _travel,
        "takeover_export": _takeover,
        "mfa_fatigue": _mfa,
    }
    for rule, variants in VARIANTS.items():
        for k, variant in enumerate(variants):
            # leave a few days of history first and room at the end for slow variants
            start = rng.uniform(5 * DAY, (days - 1) * DAY - 6 * 3600)
            rec = _Rec(b)
            entity = makers[rule](rec, rng, att, users, start, variant)
            truth.episodes.append(
                Episode(
                    episode_id=f"s{b.seed}-{rule}-{k}",
                    scenario_type=rule,
                    variant=variant,
                    entity_key=entity,
                    start_ts=min(b.epoch_of(i) for i in rec.ids),
                    end_ts=max(b.epoch_of(i) for i in rec.ids),
                    seed=b.seed,
                    event_ids=tuple(rec.ids),
                )
            )


def _targets(rng: random.Random, users: list[User], n: int) -> list[User]:
    return rng.sample(users, min(n, len(users)))


def _stuffing(
    rec: _Rec, rng: random.Random, att: _Attackers, users: list[User], t: float, variant: str
) -> str:
    if variant == "spread":
        same_asn = rng.random() < 0.5  # a hosting provider vs. a residential proxy network
        asn = HOSTING_ASN_BASE + 5000 if same_asn else None
        ctxs = [att.ctx(asn=asn) for _ in range(5)]
        victims = _targets(rng, users, 80)
        for i, u in enumerate(victims):
            t += rng.uniform(1.5, 3.0)
            rec.emit(t, u.key, ctxs[i % 5], LOGIN, FAIL, reason="bad_password")
        return f"ip:{ctxs[0].ip}"
    ctx = att.ctx()
    n, gap = (rng.randint(40, 60), (2.0, 4.0)) if variant == "fast" else (40, (18.0, 22.0))
    victims = _targets(rng, users, n)
    for u in victims:
        t += rng.uniform(*gap)
        rec.emit(t, u.key, ctx, LOGIN, FAIL, reason="bad_password")
    for u in victims[:2]:  # a couple of the guesses were right
        t += rng.uniform(5, 60)
        rec.emit(t, u.key, ctx, LOGIN, OK)
    return f"ip:{ctx.ip}"


def _spraying(
    rec: _Rec, rng: random.Random, att: _Attackers, users: list[User], t: float, variant: str
) -> str:
    if variant == "spread":
        ctxs = [att.ctx() for _ in range(5)]
        victims = _targets(rng, users, 40)
        for i, u in enumerate(victims):
            t += rng.uniform(35, 55)
            rec.emit(t, u.key, ctxs[i % 5], LOGIN, FAIL, reason="bad_password")
        return f"ip:{ctxs[0].ip}"
    ctx = att.ctx()
    n, gap = (rng.randint(30, 50), (40.0, 80.0)) if variant == "fast" else (30, (400.0, 440.0))
    for u in _targets(rng, users, n):
        t += rng.uniform(*gap)
        rec.emit(t, u.key, ctx, LOGIN, FAIL, reason="bad_password")
    return f"ip:{ctx.ip}"


def _victim(rng: random.Random, users: list[User]) -> User:
    return rng.choice([u for u in users if u.travel is None and not u.vpn and not u.office])


def _far_city(rng: random.Random, u: User, min_km: float = 2500) -> int:
    far = [i for i, c in enumerate(CITIES) if km_between(c, u.city) > min_km]
    return rng.choice(far)


def _travel(
    rec: _Rec, rng: random.Random, att: _Attackers, users: list[User], t: float, variant: str
) -> str:
    u = _victim(rng, users)
    # the real user logs in from home just before (benign, so not part of the episode)
    rec.b.emit(t, u.key, _home_ctx(u, u.devices[0]), LOGIN, OK)
    t += rng.uniform(900, 3600)
    if variant == "slow":  # a proxy in the victim's own city: nothing looks far away
        home = Ctx(
            f"198.18.{att.n + 100}.{rng.randrange(2, 250)}",
            u.asn,
            u.city.country,
            u.city.lat + rng.uniform(-0.1, 0.1),
            u.city.lon + rng.uniform(-0.1, 0.1),
            f"attacker-proxy-{att.n}",
            "python",
        )
        att.n += 1
        ctx = home
    else:
        ctx = att.ctx(city_idx=_far_city(rng, u))
    rec.emit(t, u.key, ctx, LOGIN, OK)
    t += rng.uniform(120, 480)
    if rng.random() < 0.5:
        rec.emit(t, u.key, ctx, EventType.PASSWORD_CHANGE, OK)
    else:
        rec.emit(t, u.key, ctx, EventType.DATA_EXPORT, OK, bytes_out=int(rng.uniform(2, 20) * MB))
    return u.key


def _takeover(
    rec: _Rec, rng: random.Random, att: _Attackers, users: list[User], t: float, variant: str
) -> str:
    u = _victim(rng, users)
    ctx = att.ctx(city_idx=_far_city(rng, u))
    rec.emit(t, u.key, ctx, LOGIN, OK)
    if variant == "slow":  # attacker waits past both windows
        t += rng.uniform(2700, 3300)
        rec.emit(t, u.key, ctx, EventType.PASSWORD_CHANGE, OK)
        t += rng.uniform(5400, 6000)
    else:
        t += rng.uniform(300, 900)
        rec.emit(t, u.key, ctx, EventType.PASSWORD_CHANGE, OK)
        t += rng.uniform(300, 1200)
    rec.emit(t, u.key, ctx, EventType.DATA_EXPORT, OK, bytes_out=int(rng.uniform(100, 400) * MB))
    return u.key


def _mfa(
    rec: _Rec, rng: random.Random, att: _Attackers, users: list[User], t: float, variant: str
) -> str:
    u = _victim(rng, users)
    ctx = att.ctx(city_idx=_far_city(rng, u))
    if variant == "slow":
        n, gap = 12, (172.0, 188.0)  # paced to stay under 5 prompts per 10 minutes
    else:
        n, gap = rng.randint(8, 14), (20.0, 35.0)
    for _ in range(n):
        t += rng.uniform(*gap)
        oc = rng.choice([Outcome.DENIED, Outcome.TIMEOUT])
        rec.emit(t, u.key, ctx, EventType.MFA_CHALLENGE, oc, mfa_method="push")
    if variant == "slow" or rng.random() < 0.6:  # the victim gives in
        t += rng.uniform(30, 60)
        rec.emit(t, u.key, ctx, EventType.MFA_CHALLENGE, Outcome.APPROVED, mfa_method="push")
    return u.key
