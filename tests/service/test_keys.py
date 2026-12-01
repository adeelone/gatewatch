import hmac

import pytest
from sqlalchemy import create_engine, text

from gatewatch.service import keys
from tests.service.conftest import Db


def engines(d: Db):  # type: ignore[no-untyped-def]
    return create_engine(d.admin_url), create_engine(d.app_url)


def test_create_and_authenticate(db: Db) -> None:
    admin, app = engines(db)
    token = keys.create_key(admin, "t", "read")
    p = keys.authenticate(app, token)
    assert p is not None and p.scope == "read"


def test_secret_is_not_stored(db: Db) -> None:
    admin, app = engines(db)
    token = keys.create_key(admin, "t", "ingest")
    secret = token.split(".")[2]
    with admin.connect() as c:
        stored = c.execute(text("SELECT key_hash FROM api_keys")).scalar_one()
    assert stored != secret and secret not in stored and len(stored) == 64


@pytest.mark.parametrize(
    "bad",
    [None, "", "x", "gw.short.x", "gw.deadbeef.wrong", "a.b.c.d", "gw." + "a" * 8 + ".x" * 80],
)
def test_bad_tokens_rejected(db: Db, bad: str | None) -> None:
    _, app = engines(db)
    assert keys.authenticate(app, bad) is None


def test_wrong_secret_and_revoked_key_rejected(db: Db) -> None:
    admin, app = engines(db)
    token = keys.create_key(admin, "t", "read")
    key_id = token.split(".")[1]
    assert keys.authenticate(app, f"gw.{key_id}.nope") is None
    with admin.begin() as c:
        c.execute(text("UPDATE api_keys SET revoked_at = now()"))
    assert keys.authenticate(app, token) is None


def test_comparison_is_constant_time(db: Db, monkeypatch: pytest.MonkeyPatch) -> None:
    admin, app = engines(db)
    token = keys.create_key(admin, "t", "read")
    calls: list[int] = []
    real = hmac.compare_digest
    monkeypatch.setattr(keys.hmac, "compare_digest", lambda a, b: calls.append(1) or real(a, b))
    keys.authenticate(app, token)
    keys.authenticate(app, "gw.00000000.unknownid")  # unknown id still does the comparison
    assert len(calls) == 2


def test_scope_rules() -> None:
    assert keys.Principal("i", "admin").allows("ingest")
    assert keys.Principal("i", "read").allows("read")
    assert not keys.Principal("i", "read").allows("ingest")
    assert not keys.Principal("i", "ingest").allows("read")


def test_invalid_scope_refused(db: Db) -> None:
    admin, _ = engines(db)
    with pytest.raises(ValueError):
        keys.create_key(admin, "t", "root")
