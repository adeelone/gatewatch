"""Core event model. Strict: unknown fields (e.g. a password) are rejected."""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints


def _safe_text(v: str) -> str:
    """Reject control characters (NUL breaks Postgres text) and lone surrogates."""
    if any(ord(c) < 32 or ord(c) == 127 for c in v):
        raise ValueError("control characters are not allowed")
    try:
        v.encode("utf-8")
    except UnicodeEncodeError as e:
        raise ValueError("invalid unicode") from e
    return v


def _ip(v: str) -> str:
    try:
        return str(ipaddress.ip_address(v))
    except ValueError as e:
        raise ValueError("not an IP address") from e


ShortStr = Annotated[str, StringConstraints(max_length=256), AfterValidator(_safe_text)]
IpStr = Annotated[str, StringConstraints(max_length=64), AfterValidator(_ip)]
Country = Annotated[str, StringConstraints(max_length=2), AfterValidator(_safe_text)]


class EventType(StrEnum):
    LOGIN_ATTEMPT = "login_attempt"
    MFA_CHALLENGE = "mfa_challenge"
    PASSWORD_CHANGE = "password_change"  # noqa: S105
    MFA_CHANGE = "mfa_change"
    DATA_EXPORT = "data_export"


class Outcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    DENIED = "denied"
    TIMEOUT = "timeout"  # push prompt left unanswered
    APPROVED = "approved"


class Event(BaseModel):
    """One authentication-related event. `user_key` is a keyed hash, never a username."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: ShortStr
    ts: datetime  # event time; every rule window uses this, never wall-clock time
    user_key: ShortStr
    src_ip: IpStr
    event_type: EventType
    outcome: Outcome
    asn: int | None = Field(default=None, ge=0, le=4_294_967_295)
    country: Country | None = None
    lat: float | None = Field(default=None, ge=-90, le=90)
    lon: float | None = Field(default=None, ge=-180, le=180)
    reason: ShortStr | None = None
    device_id: ShortStr | None = None
    user_agent: ShortStr | None = None
    mfa_method: ShortStr | None = None
    bytes_out: int | None = Field(default=None, ge=0)

    @property
    def epoch(self) -> float:
        ts = self.ts if self.ts.tzinfo else self.ts.replace(tzinfo=UTC)
        return ts.timestamp()


class IngestEvent(BaseModel):
    """Wire format accepted by the API: carries a username, which is hashed on arrival."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: ShortStr
    ts: datetime
    username: Annotated[
        str, StringConstraints(min_length=1, max_length=256), AfterValidator(_safe_text)
    ]
    src_ip: IpStr
    event_type: EventType
    outcome: Outcome
    asn: int | None = Field(default=None, ge=0, le=4_294_967_295)
    country: Country | None = None
    lat: float | None = Field(default=None, ge=-90, le=90)
    lon: float | None = Field(default=None, ge=-180, le=180)
    reason: ShortStr | None = None
    device_id: ShortStr | None = None
    user_agent: ShortStr | None = None
    mfa_method: ShortStr | None = None
    bytes_out: int | None = Field(default=None, ge=0)

    def to_event(self, hmac_key: bytes) -> Event:
        from gatewatch.hashing import hash_username

        data = self.model_dump(exclude={"username"})
        return Event(user_key=hash_username(self.username, hmac_key), **data)
