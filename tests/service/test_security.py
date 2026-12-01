"""Tests for each mitigation in the platform security table."""

import asyncio
import json
import logging
from collections.abc import Callable

import httpx
import pytest
from sqlalchemy import text

from gatewatch.service import keys as keystore
from gatewatch.service.app import create_app
from gatewatch.service.logs import JsonFormatter
from gatewatch.sim import simulate
from tests.service.conftest import Api

# Every authenticated route and the scope it requires. The coverage test below fails if a
# route is added to the app without being listed here.
ROUTES = [
    ("POST", "/v1/events", "ingest"),
    ("GET", "/v1/alerts", "read"),
    ("GET", "/v1/alerts/{alert_id}", "read"),
    ("PATCH", "/v1/alerts/{alert_id}", "triage"),
    ("GET", "/v1/rules", "read"),
    ("POST", "/v1/eval/runs", "admin"),
    ("GET", "/v1/eval/runs/latest", "admin"),
    ("GET", "/v1/eval/runs/{run_id}", "admin"),
    ("POST", "/v1/demo/replay", "admin"),
]
JSON = "application/json"
OPEN_ROUTES = {"/healthz", "/readyz", "/metrics"}


def one_event() -> dict:  # type: ignore[type-arg]
    e = simulate(2, days=14, n_users=60).events[0]
    d = e.model_dump(mode="json", exclude={"user_key"})
    d["username"] = "alice@example.com"
    return d


def body_for(method: str, path: str) -> dict | list | None:  # type: ignore[type-arg]
    if path == "/v1/events":
        return one_event()
    if path == "/v1/demo/replay":
        return None
    if method == "PATCH":
        return {"status": "acked"}
    if method == "POST":
        return {"seed_set": "smoke"}
    return None


# ---- spoofed events / privilege escalation ----------------------------------------------


def test_every_route_is_covered_by_the_scope_table(api: Api) -> None:
    in_app = {
        (m, r.path)  # type: ignore[attr-defined]
        for r in api.client.app.routes
        if r.path.startswith("/v1")  # type: ignore[attr-defined]
        for m in r.methods - {"HEAD", "OPTIONS"}  # type: ignore[attr-defined]
    }
    assert in_app == {(m, p) for m, p, _ in ROUTES}


def url(template: str) -> str:
    return template.format(alert_id=1, run_id=1)


@pytest.mark.parametrize(("method", "path", "scope"), ROUTES)
def test_no_key_and_bad_key_give_401(api: Api, method: str, path: str, scope: str) -> None:
    path = url(path)
    body = body_for(method, path)
    for headers in ({}, {"Authorization": "Bearer nonsense"}, {"Authorization": "Basic x"}):
        r = api.client.request(method, path, json=body, headers=headers)
        assert r.status_code == 401, (method, path, headers)
        assert r.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize("key_scope", keystore.SCOPES)
@pytest.mark.parametrize(("method", "path", "required"), ROUTES)
def test_scope_matrix(api: Api, method: str, path: str, required: str, key_scope: str) -> None:
    """Every route against every key scope: only the matching scope (or admin) gets through."""
    path = url(path)
    r = api.client.request(method, path, json=body_for(method, path), headers=api.h(key_scope))
    if key_scope in (required, "admin"):
        assert r.status_code not in (401, 403), (method, path, key_scope, r.text)
    else:
        assert r.status_code == 403, (method, path, key_scope)


def test_read_only_key_cannot_post_events(api: Api) -> None:
    r = api.client.post("/v1/events", json=one_event(), headers=api.h("read"))
    assert r.status_code == 403
    assert api.rds.llen("gw:queue") == 0


def test_open_routes_need_no_key(api: Api) -> None:
    for p in OPEN_ROUTES:
        assert api.client.get(p).status_code == 200


# ---- flooding ---------------------------------------------------------------------------


def test_oversize_body_gives_413(api: Api) -> None:
    big = {"id": "x" * 2_000_000}
    r = api.client.post("/v1/events", json=big, headers=api.h("ingest"))
    assert r.status_code == 413


def test_oversize_chunked_body_without_content_length_gives_413(api: Api) -> None:
    def chunks():  # type: ignore[no-untyped-def]
        for _ in range(30):
            yield b"x" * 100_000

    r = api.client.post(
        "/v1/events",
        content=chunks(),
        headers={**api.h("ingest"), "content-type": "application/json"},
    )
    assert r.status_code == 413


def test_batch_cap_is_500(api: Api) -> None:
    ev = one_event()
    ok = api.client.post("/v1/events", json=[ev] * 500, headers=api.h("ingest"))
    assert ok.status_code == 202
    over = api.client.post("/v1/events", json=[ev] * 501, headers=api.h("ingest"))
    assert over.status_code == 422
    empty = api.client.post("/v1/events", json=[], headers=api.h("ingest"))
    assert empty.status_code == 422


def test_rate_limit_returns_429_after_the_limit(make_api: Callable[..., Api]) -> None:
    api = make_api(rate_limit_per_minute=5)
    codes = [api.client.get("/v1/rules", headers=api.h("read")).status_code for _ in range(8)]
    assert codes == [200] * 5 + [429] * 3
    # the limit is per key, so another key is unaffected
    assert api.client.get("/v1/rules", headers=api.h("admin")).status_code == 200


def test_fifty_parallel_requests_let_through_only_the_allowed_number(
    make_api: Callable[..., Api],
) -> None:
    api = make_api(rate_limit_per_minute=10)
    app = create_app(api.settings)

    async def go() -> list[int]:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
                rs = await asyncio.gather(
                    *[c.get("/v1/rules", headers=api.h("read")) for _ in range(50)]
                )
        return [r.status_code for r in rs]

    codes = asyncio.run(go())
    assert codes.count(200) == 10 and codes.count(429) == 40


# ---- personal data ----------------------------------------------------------------------


def test_payload_with_a_password_field_gives_422(api: Api) -> None:
    ev = {**one_event(), "password": "hunter2"}
    r = api.client.post("/v1/events", json=ev, headers=api.h("ingest"))
    assert r.status_code == 422
    assert "hunter2" not in r.text  # the offending value is not echoed back
    assert api.rds.llen("gw:queue") == 0


def test_no_raw_username_reaches_any_table(api: Api) -> None:
    ev = {**one_event(), "username": "Alice.Example@corp.test"}
    assert api.client.post("/v1/events", json=ev, headers=api.h("ingest")).status_code == 202
    api.worker().drain()
    with api.admin_engine().connect() as c:
        tables = [
            r[0]
            for r in c.execute(
                text(
                    "SELECT table_schema||'.'||table_name FROM information_schema.tables "
                    "WHERE table_schema IN ('public','lab') AND table_type='BASE TABLE'"
                )
            )
        ]
        for t in tables:
            dump = json.dumps([list(map(str, r)) for r in c.execute(text(f"SELECT * FROM {t}"))])  # noqa: S608
            assert "alice" not in dump.lower(), t
    assert "alice" not in " ".join(api.rds.lrange("gw:queue", 0, -1)).lower()
    assert "alice" not in " ".join(k for k in api.rds.scan_iter("*")).lower()


# ---- poisoned input ---------------------------------------------------------------------

WEIRD = [
    "‮\u0000퟿\U0001f600\U0010ffff",  # RTL override, NUL, emoji, max code point
    "'; DROP TABLE alerts; --",
    "A" * 300,  # over the 256-character field limit
    "﻿​" * 100,
    "é" * 200,
    "%s %d {0} ${jndi:ldap://x}",
]


@pytest.mark.parametrize("weird", WEIRD)
@pytest.mark.parametrize("field", ["username", "src_ip", "device_id", "user_agent", "reason", "id"])
def test_fuzzed_strings_never_cause_a_500(api: Api, field: str, weird: str) -> None:
    ev = {**one_event(), field: weird}
    r = api.client.post("/v1/events", json=ev, headers=api.h("ingest"))
    assert r.status_code in (202, 422), r.text
    if r.status_code == 202:
        api.worker().drain()  # the worker must also survive whatever was accepted


@pytest.mark.parametrize(
    "raw",
    [
        b"not json",
        b"[" * 100000,
        b'{"a":' * 5000,
        b"\xff\xfe\x00",
        b"null",
        b'"a string"',
        b"12345678901234567890123456789012345678901234567890",
        b'{"ts": "9999-99-99"}',
        b'[{"lat": 1e999}]',
    ],
)
def test_malformed_bodies_give_422_not_500(api: Api, raw: bytes) -> None:
    r = api.client.post(
        "/v1/events", content=raw, headers={**api.h("ingest"), "content-type": "application/json"}
    )
    assert r.status_code == 422


def test_injection_in_query_params_is_inert(api: Api) -> None:
    h = api.h("read")
    r = api.client.get("/v1/alerts", params={"rule": "'; DROP TABLE alerts; --"}, headers=h)
    assert r.status_code == 200 and r.json()["total"] == 0
    assert (
        api.client.get("/v1/alerts", params={"severity": "x' OR '1'='1"}, headers=h).status_code
        == 422
    )
    assert api.client.get("/v1/alerts/1;DROP", headers=h).status_code == 422
    with api.admin_engine().connect() as c:
        assert c.execute(text("SELECT count(*) FROM alerts")).scalar_one() == 0  # table still there


def test_logs_are_valid_json_and_never_contain_bodies_or_keys(api: Api) -> None:
    records: list[str] = []

    class Capture(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(JsonFormatter().format(record))

    h = Capture()
    logging.getLogger("gatewatch").addHandler(h)
    try:
        secret_body = {**one_event(), "reason": "SECRET-BODY-MARKER-‮\U0001f600"}
        api.client.post("/v1/events", json=secret_body, headers=api.h("ingest"))
        api.client.get("/v1/alerts/‮%00weird", headers=api.h("read"))
    finally:
        logging.getLogger("gatewatch").removeHandler(h)
    assert records
    for line in records:
        json.loads(line)  # every line is valid JSON, whatever the input was
        assert "SECRET-BODY-MARKER" not in line
        assert api.tokens["ingest"].split(".")[2] not in line


def test_full_queue_returns_503_instead_of_growing_without_bound(
    make_api: Callable[..., Api],
) -> None:
    api = make_api(max_queue=3)
    ev = one_event()
    first = api.client.post("/v1/events", json=[ev] * 5, headers=api.h("ingest"))
    assert first.status_code == 202  # accepted: the queue was empty when it arrived
    second = api.client.post("/v1/events", json=ev, headers=api.h("ingest"))
    assert second.status_code == 503
    api.worker().drain()
    assert api.client.post("/v1/events", json=ev, headers=api.h("ingest")).status_code == 202
