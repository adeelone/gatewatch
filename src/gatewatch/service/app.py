"""The HTTP API: ingest, alerts, rules, evaluation, health and metrics."""

import json
import time
from collections.abc import Callable
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Annotated, Any, Literal

import redis
from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import Engine, text
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from gatewatch.models import IngestEvent
from gatewatch.service import keys as keystore
from gatewatch.service.config import Settings
from gatewatch.service.db import make_engine
from gatewatch.service.logs import log_fields, setup_logging
from gatewatch.service.metrics import render_metrics
from gatewatch.service.redisstore import EventQueue, RateLimiter
from gatewatch.service.worker import sync_rules

API_CSP = "default-src 'none'; frame-ancestors 'none'"
PAGE_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)
SEVERITIES = Literal["low", "medium", "high", "critical"]
STATUSES = Literal["open", "acked", "closed"]


class BodyLimit:
    """Reject request bodies over the cap with 413, whether or not Content-Length is honest."""

    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        declared = dict(scope["headers"]).get(b"content-length")
        if declared is not None and declared.isdigit() and int(declared) > self.max_bytes:
            await self._reject(send)
            return
        seen = 0
        over = False

        async def limited() -> Message:
            nonlocal seen, over
            msg = await receive()
            if msg["type"] == "http.request":
                seen += len(msg.get("body", b""))
                if seen > self.max_bytes:
                    over = True
                    return {"type": "http.request", "body": b"", "more_body": False}
            return msg

        started = False

        async def guarded_send(message: Message) -> None:
            nonlocal started
            if over and not started:
                started = True
                await self._reject(send)
                return
            if not over:
                await send(message)

        await self.app(scope, limited, guarded_send)

    async def _reject(self, send: Send) -> None:
        body = b'{"detail":"request body too large"}'
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


class Triage(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["acked", "closed"]


class EvalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    seed_set: Literal["tune", "heldout", "smoke"] = "heldout"


def _clean_errors(e: ValidationError) -> list[dict[str, Any]]:
    """Validation errors without echoing the offending input back."""
    return [
        {"loc": [str(x) for x in err["loc"]], "msg": err["msg"], "type": err["type"]}
        for err in e.errors(include_url=False, include_context=False, include_input=False)[:20]
    ]


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or Settings.from_env()
    logger = setup_logging()

    @asynccontextmanager
    async def lifespan(app: FastAPI):  # type: ignore[no-untyped-def]
        app.state.db = make_engine(cfg.database_url)
        app.state.redis = redis.Redis.from_url(cfg.redis_url, decode_responses=True)
        app.state.queue = EventQueue(app.state.redis)
        app.state.limiter = RateLimiter(app.state.redis, cfg.rate_limit_per_minute)
        sync_rules(app.state.db)
        yield
        app.state.db.dispose()

    app = FastAPI(
        title="Gatewatch", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(cfg.cors_origins),
        allow_methods=["GET", "POST", "PATCH"],
        allow_headers=["Authorization", "Content-Type"],
        allow_credentials=False,
    )

    @app.middleware("http")
    async def headers_and_logs(request: Request, call_next: Callable[..., Any]) -> Response:
        start = time.perf_counter()
        resp: Response = await call_next(request)
        is_api = request.url.path.startswith(("/v1", "/healthz", "/readyz", "/metrics"))
        resp.headers["Content-Security-Policy"] = API_CSP if is_api else PAGE_CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        if is_api:
            resp.headers["Cache-Control"] = "no-store"
        log_fields(
            logger,
            "request",
            method=request.method,
            path=request.url.path,
            status=resp.status_code,
            ms=round((time.perf_counter() - start) * 1000, 1),
            key_id=getattr(request.state, "key_id", None),
        )
        return resp

    app.add_middleware(BodyLimit, max_bytes=cfg.max_body_bytes)

    def db_of(request: Request) -> Engine:
        return request.app.state.db  # type: ignore[no-any-return]

    def require(scope: str) -> Callable[..., keystore.Principal]:
        def dep(
            request: Request, authorization: Annotated[str | None, Header()] = None
        ) -> keystore.Principal:
            token = None
            if authorization and authorization.lower().startswith("bearer "):
                token = authorization[7:].strip()
            principal = keystore.authenticate(db_of(request), token)
            if principal is None:
                raise HTTPException(
                    401, "invalid or missing API key", headers={"WWW-Authenticate": "Bearer"}
                )
            request.state.key_id = principal.key_id
            if not principal.allows(scope):
                raise HTTPException(403, "key scope does not allow this route")
            if not request.app.state.limiter.allow(principal.key_id):
                raise HTTPException(429, "rate limit exceeded", headers={"Retry-After": "60"})
            return principal

        return dep

    # ---- ingest -------------------------------------------------------------------------
    @app.post("/v1/events", status_code=202)
    async def ingest(
        request: Request, _: Annotated[keystore.Principal, Depends(require("ingest"))]
    ) -> Any:
        try:
            payload = json.loads(await request.body())
        except (ValueError, RecursionError):
            return JSONResponse({"detail": "body is not valid JSON"}, status_code=422)
        items = payload if isinstance(payload, list) else [payload]
        if not items or len(items) > cfg.max_batch:
            return JSONResponse(
                {"detail": f"send between 1 and {cfg.max_batch} events"}, status_code=422
            )
        try:
            events = [IngestEvent.model_validate(i).to_event(cfg.hmac_key) for i in items]
        except ValidationError as e:
            return JSONResponse({"detail": _clean_errors(e)}, status_code=422)
        queue: EventQueue = request.app.state.queue
        if await run_in_threadpool(queue.depth) >= cfg.max_queue:
            return JSONResponse({"detail": "queue full, retry later"}, status_code=503)
        await run_in_threadpool(queue.push, events)
        return {"accepted": len(events)}

    # ---- alerts -------------------------------------------------------------------------
    ALERT_COLS = (
        "id, rule_id, rule_version, severity, attack_id, entity_key, first_event_ts, "
        "last_event_ts, status, created_at"
    )

    @app.get("/v1/alerts")
    def list_alerts(
        request: Request,
        _: Annotated[keystore.Principal, Depends(require("read"))],
        severity: SEVERITIES | None = None,
        rule: Annotated[str | None, Field(max_length=64)] = None,
        status: STATUSES | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: Annotated[int, Field(ge=1, le=200)] = 50,
        offset: Annotated[int, Field(ge=0)] = 0,
    ) -> Any:
        where, params = [], {"limit": limit, "offset": offset}
        for col, val, op in (
            ("severity", severity, "="),
            ("rule_id", rule, "="),
            ("status", status, "="),
            ("last_event_ts", since, ">="),
            ("last_event_ts", until, "<="),
        ):
            if val is not None:
                key = f"p{len(params)}"
                where.append(f"{col} {op} :{key}")
                params[key] = val  # type: ignore[assignment]
        clause = f"WHERE {' AND '.join(where)}" if where else ""
        with db_of(request).connect() as c:
            total = c.execute(text(f"SELECT count(*) FROM alerts {clause}"), params).scalar_one()  # noqa: S608
            rows = c.execute(
                text(
                    f"SELECT {ALERT_COLS} FROM alerts {clause} "  # noqa: S608
                    "ORDER BY last_event_ts DESC, id DESC LIMIT :limit OFFSET :offset"
                ),
                params,
            )
            items = [dict(r._mapping) for r in rows]
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    @app.get("/v1/alerts/{alert_id}")
    def get_alert(
        alert_id: int, request: Request, _: Annotated[keystore.Principal, Depends(require("read"))]
    ) -> Any:
        with db_of(request).connect() as c:
            row = c.execute(
                text(f"SELECT {ALERT_COLS} FROM alerts WHERE id = :i"),  # noqa: S608
                {"i": alert_id},
            ).first()
            if row is None:
                raise HTTPException(404, "alert not found")
            ev = c.execute(
                text(
                    "SELECT ae.position, ae.event_id, e.ts, e.user_key, e.src_ip, e.asn, "
                    "e.country, e.event_type, e.outcome, e.reason, e.device_id, e.bytes_out, "
                    "(e.id IS NULL) AS purged "
                    "FROM alert_evidence ae LEFT JOIN events e ON e.id = ae.event_id "
                    "WHERE ae.alert_id = :i ORDER BY e.ts NULLS LAST, ae.position"
                ),
                {"i": alert_id},
            )
            evidence = [dict(r._mapping) for r in ev]
        return {**dict(row._mapping), "evidence": evidence}

    @app.patch("/v1/alerts/{alert_id}")
    def triage(
        alert_id: int,
        body: Triage,
        request: Request,
        _: Annotated[keystore.Principal, Depends(require("triage"))],
    ) -> Any:
        allowed_from = {"acked": ("open",), "closed": ("open", "acked")}[body.status]
        with db_of(request).begin() as c:
            cur = c.execute(
                text("SELECT status FROM alerts WHERE id = :i FOR UPDATE"), {"i": alert_id}
            ).scalar()
            if cur is None:
                raise HTTPException(404, "alert not found")
            if cur != body.status:
                if cur not in allowed_from:
                    raise HTTPException(409, f"cannot move an alert from {cur} to {body.status}")
                c.execute(
                    text("UPDATE alerts SET status = :s WHERE id = :i"),
                    {"s": body.status, "i": alert_id},
                )
        return {"id": alert_id, "status": body.status}

    @app.get("/v1/rules")
    def list_rules(
        request: Request, _: Annotated[keystore.Principal, Depends(require("read"))]
    ) -> Any:
        with db_of(request).connect() as c:
            rows = c.execute(
                text(
                    "SELECT id, version, attack_id, severity, params, enabled "
                    "FROM rules ORDER BY id, version DESC"
                )
            )
            return {"items": [dict(r._mapping) for r in rows]}

    # ---- evaluation ---------------------------------------------------------------------
    @app.post("/v1/eval/runs", status_code=202)
    def start_eval(
        body: EvalRequest,
        request: Request,
        tasks: BackgroundTasks,
        _: Annotated[keystore.Principal, Depends(require("admin"))],
    ) -> Any:
        from gatewatch.service.evalrun import create_run, execute_run

        run_id = create_run(db_of(request), body.seed_set)
        tasks.add_task(execute_run, db_of(request), cfg.eval_database_url, run_id, body.seed_set)
        return {"id": run_id, "status": "running"}

    @app.get("/v1/eval/runs/latest")
    def latest_eval(
        request: Request, _: Annotated[keystore.Principal, Depends(require("admin"))]
    ) -> Any:
        with db_of(request).connect() as c:
            run = c.execute(
                text("SELECT id FROM eval_runs WHERE status = 'done' ORDER BY id DESC LIMIT 1")
            ).scalar()
        if run is None:
            raise HTTPException(404, "no finished evaluation run yet")
        return get_eval(run, request, _)

    @app.post("/v1/demo/replay", status_code=202)
    def demo_replay(
        request: Request, _: Annotated[keystore.Principal, Depends(require("admin"))]
    ) -> Any:
        """Queue one simulated credential-stuffing burst, stamped with the current time."""
        from gatewatch.service.demo import stuffing_episode

        events = stuffing_episode()
        request.app.state.queue.push(events)
        return {"accepted": len(events)}

    @app.get("/v1/eval/runs/{run_id}")
    def get_eval(
        run_id: int, request: Request, _: Annotated[keystore.Principal, Depends(require("admin"))]
    ) -> Any:
        with db_of(request).connect() as c:
            run = c.execute(text("SELECT * FROM eval_runs WHERE id = :i"), {"i": run_id}).first()
            if run is None:
                raise HTTPException(404, "eval run not found")
            res = c.execute(
                text("SELECT * FROM eval_results WHERE run_id = :i ORDER BY rule_id"), {"i": run_id}
            )
            return {**dict(run._mapping), "results": [dict(r._mapping) for r in res]}

    # ---- health and metrics (no key needed) ---------------------------------------------
    @app.get("/healthz")
    def healthz() -> Any:
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz(request: Request) -> Any:
        try:
            with db_of(request).connect() as c:
                c.execute(text("SELECT 1"))
            request.app.state.redis.ping()
        except Exception:
            return JSONResponse({"status": "unavailable"}, status_code=503)
        return {"status": "ready"}

    @app.get("/metrics")
    def metrics(request: Request) -> Response:
        body, ctype = render_metrics(db_of(request), request.app.state.redis)
        return Response(body, media_type=ctype)

    _mount_dashboard(app)
    return app


def _mount_dashboard(app: FastAPI) -> None:
    """Serve the built React page from the same origin when it has been built."""
    import os
    from pathlib import Path

    from fastapi.staticfiles import StaticFiles

    default = Path(__file__).resolve().parents[3] / "web" / "dist"
    dist = Path(os.environ.get("WEB_DIST", default))
    if dist.is_dir():
        app.mount("/", StaticFiles(directory=dist, html=True), name="dashboard")
