"""Service tests need real Postgres and Redis (set the TEST_* variables; CI provides both)."""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from dataclasses import dataclass

import pytest
import redis
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from gatewatch.service.db import migrate, url_for_role

ADMIN = os.environ.get("TEST_ADMIN_DATABASE_URL")
REDIS = os.environ.get("TEST_REDIS_URL")
PASSWORDS = {
    "APP_DB_PASSWORD": "app-pw",
    "RETENTION_DB_PASSWORD": "ret-pw",
    "EVAL_DB_PASSWORD": "ev-pw",
}


@dataclass
class Db:
    admin_url: str
    app_url: str
    retention_url: str
    eval_url: str


@pytest.fixture(scope="session")
def db() -> Iterator[Db]:
    if not ADMIN:
        pytest.skip("TEST_ADMIN_DATABASE_URL not set")
    name = f"gw_test_{uuid.uuid4().hex[:8]}"
    root = create_engine(ADMIN, isolation_level="AUTOCOMMIT")
    with root.connect() as c:
        c.execute(text(f'CREATE DATABASE "{name}"'))
    admin_url = make_url(ADMIN).set(database=name).render_as_string(False)
    os.environ.update(PASSWORDS)
    migrate(admin_url)
    yield Db(
        admin_url,
        url_for_role(admin_url, "gatewatch_app", PASSWORDS["APP_DB_PASSWORD"]),
        url_for_role(admin_url, "gatewatch_retention", PASSWORDS["RETENTION_DB_PASSWORD"]),
        url_for_role(admin_url, "gatewatch_eval", PASSWORDS["EVAL_DB_PASSWORD"]),
    )
    with root.connect() as c:
        c.execute(text(f'DROP DATABASE "{name}" WITH (FORCE)'))
    root.dispose()


@pytest.fixture(autouse=True)
def clean(request: pytest.FixtureRequest) -> None:
    """Empty tables and Redis between tests, but only for tests that use them."""
    if "db" in request.fixturenames:
        d: Db = request.getfixturevalue("db")
        eng = create_engine(d.admin_url)
        with eng.begin() as c:
            c.execute(
                text(
                    "TRUNCATE alert_evidence, alerts, events, rules, eval_results, eval_runs, "
                    "api_keys, lab.ground_truth_events, lab.ground_truth RESTART IDENTITY CASCADE"
                )
            )
        eng.dispose()
    if "rds" in request.fixturenames:
        request.getfixturevalue("rds").flushdb()


@pytest.fixture
def rds() -> redis.Redis:
    if not REDIS:
        pytest.skip("TEST_REDIS_URL not set")
    return redis.Redis.from_url(REDIS, decode_responses=True)


# ---- API fixture -------------------------------------------------------------------------
from collections.abc import Callable  # noqa: E402

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy.engine import Engine  # noqa: E402

from gatewatch.service import keys as keystore  # noqa: E402
from gatewatch.service.app import create_app  # noqa: E402
from gatewatch.service.config import Settings  # noqa: E402
from gatewatch.service.worker import Worker  # noqa: E402

HMAC_KEY = b"test-hmac-key-0123456789abcdef-xx"


@dataclass
class Api:
    client: TestClient
    tokens: dict[str, str]
    db: Db
    rds: redis.Redis
    settings: Settings

    def h(self, scope: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.tokens[scope]}"}

    def worker(self) -> Worker:
        from gatewatch.service.db import make_engine

        return Worker(make_engine(self.db.app_url), self.rds)

    def admin_engine(self) -> Engine:
        return create_engine(self.db.admin_url)


@pytest.fixture
def make_api(db: Db, rds: redis.Redis) -> Iterator[Callable[..., Api]]:
    clients: list[TestClient] = []

    def build(**overrides: object) -> Api:
        base: dict[str, object] = {
            "database_url": db.app_url,
            "admin_database_url": db.admin_url,
            "redis_url": REDIS,
            "hmac_key": HMAC_KEY,
            "cors_origins": ("http://localhost:5173",),
            "rate_limit_per_minute": 100000,
            "eval_database_url": db.eval_url,
        }
        base.update(overrides)
        settings = Settings(**base)  # type: ignore[arg-type]
        client = TestClient(create_app(settings))
        client.__enter__()
        clients.append(client)
        admin = create_engine(db.admin_url)
        tokens = {s: keystore.create_key(admin, f"t-{s}", s) for s in keystore.SCOPES}
        admin.dispose()
        return Api(client, tokens, db, rds, settings)

    yield build
    for c in clients:
        c.__exit__(None, None, None)


@pytest.fixture
def api(make_api: Callable[..., Api]) -> Api:
    return make_api()
