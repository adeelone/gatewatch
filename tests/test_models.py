from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from gatewatch.hashing import hash_username
from gatewatch.models import Event, IngestEvent

BASE = {
    "id": "e1",
    "ts": datetime(2026, 1, 1, tzinfo=UTC),
    "src_ip": "203.0.113.5",
    "event_type": "login_attempt",
    "outcome": "failure",
}


def test_event_rejects_extra_fields() -> None:
    with pytest.raises(ValidationError):
        Event(user_key="k", password="hunter2", **BASE)  # type: ignore[call-arg]


def test_ingest_rejects_password_field() -> None:
    with pytest.raises(ValidationError):
        IngestEvent(username="alice", password="x", **BASE)  # type: ignore[call-arg]


def test_ingest_hashes_username() -> None:
    ev = IngestEvent(username="Alice", **BASE).to_event(b"k" * 32)
    assert "alice" not in ev.model_dump_json().lower()
    assert ev.user_key == hash_username("alice", b"k" * 32)


def test_hash_is_keyed_and_normalized() -> None:
    assert hash_username("Alice ", b"a") == hash_username("alice", b"a")
    assert hash_username("alice", b"a") != hash_username("alice", b"b")


def test_empty_key_refused() -> None:
    with pytest.raises(ValueError):
        hash_username("alice", b"")


def test_bad_coordinates_rejected() -> None:
    with pytest.raises(ValidationError):
        Event(user_key="k", lat=123.0, **BASE)  # type: ignore[arg-type]


def test_oversize_string_rejected() -> None:
    with pytest.raises(ValidationError):
        Event(user_key="k" * 1000, **BASE)  # type: ignore[arg-type]
