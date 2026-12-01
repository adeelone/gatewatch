"""Normal traffic, including the hard negatives that make false positives measurable.

Hard negatives: a shared office IP, an office SSO glitch day, password-manager misfires,
forgotten-password bursts, flaky phone apps, real travelers, VPN switching, phone replacement.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from math import asin, cos, radians, sin, sqrt
from typing import NamedTuple

from gatewatch.hashing import hash_username
from gatewatch.models import Event, EventType, Outcome
from gatewatch.sim.cities import CITIES, ISP_ASN_BASE, VPN_ASNS, City

DAY = 86400.0
BASE_TIME = datetime(2026, 1, 5, tzinfo=UTC)  # a Monday
SIM_KEY = b"gatewatch-simulator-not-a-secret"
OFFICE_IP = "100.127.0.10"
OFFICE_ASN = ISP_ASN_BASE + 999
HQ = CITIES[0]
USER_AGENTS = ["Chrome/Win", "Safari/Mac", "Firefox/Linux", "App/iOS", "App/Android"]
MB = 1024 * 1024


def km_between(a: City, b: City) -> float:
    dlat, dlon = radians(b.lat - a.lat), radians(b.lon - a.lon)
    h = sin(dlat / 2) ** 2 + cos(radians(a.lat)) * cos(radians(b.lat)) * sin(dlon / 2) ** 2
    return 2 * 6371.0 * asin(sqrt(h))


class Ctx(NamedTuple):
    """Where and on what a session happens."""

    ip: str
    asn: int
    country: str
    lat: float
    lon: float
    device: str
    ua: str


@dataclass
class User:
    idx: int
    key: str
    city: City
    devices: list[str]
    ip: str
    asn: int
    lat: float
    lon: float
    mean_hour: float
    per_day: float
    office: bool = False
    vpn: bool = False
    pwmgr: bool = False
    flaky_phone: bool = False
    travel: tuple[int, City] | None = None  # (start day, destination)
    replace_phone_day: int | None = None
    replace_big_export: bool = False
    ua: str = "Chrome/Win"
    extra: dict[str, float] = field(default_factory=dict)


class Builder:
    """Collects events with deterministic ids; ordering is by (time, creation order)."""

    def __init__(self, seed: int) -> None:
        self.seed = seed
        self._rows: list[tuple[float, int, Event]] = []

    def emit(
        self,
        t: float,
        user_key: str,
        ctx: Ctx,
        event_type: EventType,
        outcome: Outcome,
        **kw: object,
    ) -> str:
        n = len(self._rows)
        ev = Event(
            id=f"s{self.seed}-{n:07d}",
            ts=BASE_TIME + timedelta(seconds=t),
            user_key=user_key,
            src_ip=ctx.ip,
            event_type=event_type,
            outcome=outcome,
            asn=ctx.asn,
            country=ctx.country,
            lat=ctx.lat,
            lon=ctx.lon,
            device_id=ctx.device,
            user_agent=ctx.ua,
            **kw,
        )
        self._rows.append((t, n, ev))
        return ev.id

    def epoch_of(self, event_id: str) -> float:
        return self._rows[int(event_id.rsplit("-", 1)[1])][2].epoch

    def events(self) -> list[Event]:
        return [e for _, _, e in sorted(self._rows, key=lambda r: (r[0], r[1]))]


def make_users(rng: random.Random, n_users: int) -> list[User]:
    users: list[User] = []
    for i in range(n_users):
        office = i < 40
        city = HQ if office else rng.choice(CITIES)
        ci = CITIES.index(city)
        isp = rng.randrange(3)
        ndev = rng.choice([1, 1, 2])
        # home IPs: one /24 per user so unrelated users never share a network
        ip = f"100.{64 + i // 250}.{i % 250}.{rng.randrange(2, 250)}"
        users.append(
            User(
                idx=i,
                key=hash_username(f"user{i:04d}", SIM_KEY),
                city=city,
                devices=[f"dev-{i}-{k}" for k in range(ndev)],
                ip=ip,
                asn=ISP_ASN_BASE + ci * 10 + isp,
                lat=city.lat + rng.uniform(-0.1, 0.1),
                lon=city.lon + rng.uniform(-0.1, 0.1),
                # logins cluster in the user's local daytime; shift by longitude to UTC
                mean_hour=(rng.uniform(8, 19) - city.lon / 15) % 24,
                per_day=rng.choice([1.0, 1.5, 2.0, 3.0]),
                office=office,
                vpn=rng.random() < 0.05,
                pwmgr=rng.random() < 0.03,
                flaky_phone=rng.random() < 0.03,
                ua=rng.choice(USER_AGENTS),
            )
        )
    return users


def assign_life_events(rng: random.Random, users: list[User], days: int) -> None:
    """Travelers and phone replacements; both are legitimate and look suspicious."""
    for u in users:
        if rng.random() < 0.02 and days >= 8:
            dest = rng.choice([c for c in CITIES if km_between(c, u.city) > 1500])
            u.travel = (rng.randrange(2, days - 5), dest)
        if rng.random() < 0.01 and days >= 8:
            u.replace_phone_day = rng.randrange(3, days - 2)
            u.replace_big_export = rng.random() < 0.2


def _home_ctx(u: User, device: str) -> Ctx:
    return Ctx(u.ip, u.asn, u.city.country, u.lat, u.lon, device, u.ua)


def _city_ctx(rng: random.Random, u: User, city: City, device: str, ci: int) -> Ctx:
    ip = f"100.{100 + ci}.{rng.randrange(0, 250)}.{rng.randrange(2, 250)}"
    return Ctx(ip, ISP_ASN_BASE + ci * 10 + 5, city.country, city.lat, city.lon, device, u.ua)


def _vpn_ctx(rng: random.Random, u: User, device: str) -> Ctx:
    city = rng.choice(CITIES)
    asn = rng.choice(VPN_ASNS)
    ip = f"100.126.{VPN_ASNS.index(asn)}.{rng.randrange(2, 250)}"
    return Ctx(ip, asn, city.country, city.lat, city.lon, device, u.ua)


def _session(b: Builder, rng: random.Random, u: User, t: float, ctx: Ctx) -> None:
    """One login (with its failures, MFA prompts and routine follow-ups)."""
    # failures before the success
    reason = "bad_password"
    if u.pwmgr and rng.random() < 0.6:
        n_fail = rng.randint(2, 4)  # password manager keeps submitting a stale password
        gap = (3, 10)
    elif rng.random() < 0.01:
        n_fail = rng.randint(2, 4)  # forgotten password
        gap = (10, 40)
    elif rng.random() < 0.03:
        n_fail = 1  # typo
        gap = (20, 60)
        reason = "typo"
    else:
        n_fail = 0
        gap = (0, 0)
    for _ in range(n_fail):
        b.emit(t, u.key, ctx, EventType.LOGIN_ATTEMPT, Outcome.FAILURE, reason=reason)
        t += rng.uniform(*gap)
    b.emit(t, u.key, ctx, EventType.LOGIN_ATTEMPT, Outcome.SUCCESS)

    if u.flaky_phone and rng.random() < 0.4:
        for _ in range(rng.randint(3, 6)):  # app not receiving pushes
            t += rng.uniform(20, 40)
            b.emit(t, u.key, ctx, EventType.MFA_CHALLENGE, Outcome.TIMEOUT, mfa_method="push")
        t += rng.uniform(20, 40)
        b.emit(t, u.key, ctx, EventType.MFA_CHALLENGE, Outcome.APPROVED, mfa_method="push")
    elif rng.random() < 0.35:
        b.emit(t + 3, u.key, ctx, EventType.MFA_CHALLENGE, Outcome.APPROVED, mfa_method="push")

    if rng.random() < 0.04:  # small legitimate export
        b.emit(
            t + rng.uniform(60, 1200),
            u.key,
            ctx,
            EventType.DATA_EXPORT,
            Outcome.SUCCESS,
            bytes_out=int(rng.uniform(0.1, 20) * MB),
        )
    if rng.random() < 0.002:  # a heavy user doing a big export from a known device
        b.emit(
            t + rng.uniform(60, 1200),
            u.key,
            ctx,
            EventType.DATA_EXPORT,
            Outcome.SUCCESS,
            bytes_out=int(rng.uniform(50, 120) * MB),
        )
    if rng.random() < 1 / 60:  # routine password change
        b.emit(t + rng.uniform(300, 900), u.key, ctx, EventType.PASSWORD_CHANGE, Outcome.SUCCESS)


def _flight_hours(a: City, b: City) -> float:
    return km_between(a, b) / 700 + 2


def generate_background(b: Builder, rng: random.Random, users: list[User], days: int) -> None:
    glitch_day: int | None = None
    if rng.random() < 0.5:
        weekdays = [d for d in range(days) if d % 7 < 5 and d > 0]
        glitch_day = rng.choice(weekdays)

    for u in users:
        for d in range(days):
            weekday = d % 7 < 5
            device_idx = 0
            replaced = u.replace_phone_day is not None and d >= u.replace_phone_day
            device = f"dev-{u.idx}-new" if replaced else u.devices[device_idx]

            if u.office and weekday:
                t = d * DAY + rng.uniform(13.5, 14.5) * 3600  # 8:30-9:30 in the HQ city
                office_ctx = Ctx(OFFICE_IP, OFFICE_ASN, HQ.country, HQ.lat, HQ.lon, device, u.ua)
                if d == glitch_day and rng.random() < 0.35:
                    for _ in range(rng.randint(1, 2)):  # SSO hiccup: stale session, retry
                        b.emit(
                            t,
                            u.key,
                            office_ctx,
                            EventType.LOGIN_ATTEMPT,
                            Outcome.FAILURE,
                            reason="sso_error",
                        )
                        t += rng.uniform(20, 120)
                _session(b, rng, u, t, office_ctx)

            n = max(0, round(rng.gauss(u.per_day, 0.9)))
            if u.office and weekday:
                n = max(0, n - 1)
            for _ in range(n):
                t = d * DAY + ((rng.gauss(u.mean_hour, 2.0)) % 24) * 3600
                ctx = _context_for(rng, u, t, device)
                if ctx is not None:
                    _session(b, rng, u, t, ctx)

        if u.replace_phone_day is not None:
            _phone_replacement(b, rng, u)


def _context_for(rng: random.Random, u: User, t: float, device: str) -> Ctx | None:
    if u.travel is not None:
        start, dest = u.travel
        t_dep = start * DAY + 6 * 3600
        t_arr = t_dep + _flight_hours(u.city, dest) * 3600
        t_back_dep = (start + 3) * DAY
        t_back_arr = t_back_dep + _flight_hours(u.city, dest) * 3600
        if t_dep <= t < t_arr or t_back_dep <= t < t_back_arr:
            return None  # in the air
        if t_arr <= t < t_back_dep:
            return _city_ctx(rng, u, dest, device, CITIES.index(dest))
    if u.vpn and rng.random() < 0.3:
        return _vpn_ctx(rng, u, device)
    return _home_ctx(u, device)


def _phone_replacement(b: Builder, rng: random.Random, u: User) -> None:
    """New device, MFA re-enrolment, small exports; occasionally also a big export."""
    assert u.replace_phone_day is not None
    t = u.replace_phone_day * DAY + ((u.mean_hour + rng.uniform(-1, 1)) % 24) * 3600
    ctx = _home_ctx(u, f"dev-{u.idx}-new")
    b.emit(t, u.key, ctx, EventType.LOGIN_ATTEMPT, Outcome.SUCCESS)
    t += rng.uniform(120, 480)
    b.emit(t, u.key, ctx, EventType.MFA_CHANGE, Outcome.SUCCESS, mfa_method="push")
    if rng.random() < 0.5:
        b.emit(t + 60, u.key, ctx, EventType.PASSWORD_CHANGE, Outcome.SUCCESS)
    if u.replace_big_export:
        b.emit(
            t + rng.uniform(600, 2400),
            u.key,
            ctx,
            EventType.DATA_EXPORT,
            Outcome.SUCCESS,
            bytes_out=int(rng.uniform(60, 200) * MB),
        )
