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
