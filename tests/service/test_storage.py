from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import ProgrammingError

from gatewatch.service import hunting
from gatewatch.service.retention import purge_events
from tests.service.conftest import Db

NOW = datetime(2026, 2, 1, 12, tzinfo=UTC)


def seed_alert(d: Db) -> int:
    eng = create_engine(d.app_url)
    with eng.begin() as c:
        aid = c.execute(
            text(
                "INSERT INTO alerts (rule_id, rule_version, severity, attack_id, entity_key, "
                "first_event_ts, last_event_ts, dedup_key) "
                "VALUES ('r',1,'high','T1','e',now(),now(),'k') RETURNING id"
            )
        ).scalar_one()
        c.execute(text("INSERT INTO alert_evidence VALUES (:a,'ev1',0)"), {"a": aid})
    eng.dispose()
    return int(aid)


def test_all_tables_exist(db: Db) -> None:
    eng = create_engine(db.admin_url)
    with eng.connect() as c:
        names = {
            r[0]
            for r in c.execute(
                text("SELECT table_schema||'.'||table_name FROM information_schema.tables")
            )
        }
    for t in (
        "events",
        "alerts",
        "alert_evidence",
        "rules",
        "eval_runs",
        "eval_results",
        "api_keys",
    ):
        assert f"public.{t}" in names
    assert {"lab.ground_truth", "lab.ground_truth_events"} <= names


@pytest.mark.parametrize(
    "sql",
    [
        "DELETE FROM alerts",
        "DELETE FROM alert_evidence",
        "DELETE FROM events",
        "UPDATE alerts SET rule_id = 'tampered'",
        "UPDATE alert_evidence SET event_id = 'x'",
        "TRUNCATE alerts CASCADE",
        "SELECT * FROM lab.ground_truth",
    ],
)
def test_app_role_cannot_tamper_or_read_ground_truth(db: Db, sql: str) -> None:
    seed_alert(db)
    eng = create_engine(db.app_url)
    with pytest.raises(ProgrammingError, match="permission denied"), eng.begin() as c:
        c.execute(text(sql))
    eng.dispose()


def test_app_role_can_triage_status_only(db: Db) -> None:
    aid = seed_alert(db)
    eng = create_engine(db.app_url)
    with eng.begin() as c:
        c.execute(text("UPDATE alerts SET status='acked' WHERE id=:i"), {"i": aid})
    eng.dispose()


def insert_event(c, eid: str, ts: datetime, **kw) -> None:  # type: ignore[no-untyped-def]
    row = {
        "id": eid,
        "ts": ts,
        "user_key": "u",
        "src_ip": "1.1.1.1",
        "event_type": "login_attempt",
        "outcome": "failure",
        "bytes_out": None,
        "received_at": ts,
    }
    row.update(kw)
    c.execute(
        text(
            "INSERT INTO events (id, ts, received_at, user_key, src_ip, event_type, outcome, "
            "bytes_out) VALUES (:id,:ts,:received_at,:user_key,:src_ip,:event_type,:outcome,"
            ":bytes_out)"
        ),
        row,
    )


def test_retention_purges_old_events_but_keeps_alerts(db: Db) -> None:
    seed_alert(db)
    eng = create_engine(db.admin_url)
    with eng.begin() as c:
        insert_event(c, "old", datetime.now(UTC) - timedelta(days=31))
        insert_event(c, "new", datetime.now(UTC) - timedelta(days=29))
    assert purge_events(db.retention_url, 30) == 1
    with eng.connect() as c:
        assert [r[0] for r in c.execute(text("SELECT id FROM events"))] == ["new"]
        assert c.execute(text("SELECT count(*) FROM alerts")).scalar_one() == 1
    eng.dispose()


def test_hunting_queries_run_and_find_the_planted_pattern(db: Db) -> None:
    eng = create_engine(db.admin_url)
    with eng.begin() as c:
        for i in range(6):  # one IP failing against several accounts
            insert_event(c, f"f{i}", NOW - timedelta(minutes=i), user_key=f"u{i}", src_ip="9.9.9.9")
        for i in range(5):  # one account hit from five IPs
            insert_event(
                c, f"m{i}", NOW - timedelta(hours=2), user_key="victim", src_ip=f"8.8.8.{i}"
            )
        insert_event(
            c,
            "pc",
            NOW - timedelta(minutes=50),
            user_key="v2",
            event_type="password_change",
            outcome="success",
        )
        insert_event(
            c,
            "ex",
            NOW - timedelta(minutes=30),
            user_key="v2",
            event_type="data_export",
            outcome="success",
            bytes_out=80 * 1024 * 1024,
        )
    with eng.connect() as c:
        top = hunting.run(c, "top_failing_ips_last_hour")
        assert top[0]["src_ip"] == "9.9.9.9" and top[0]["failures"] == 6
        many = hunting.run(c, "accounts_hit_from_many_ips")
        assert many[0]["user_key"] == "victim" and many[0]["ips"] == 5
        big = hunting.run(c, "large_export_after_credential_change")
        assert big[0]["user_key"] == "v2"
        with pytest.raises(KeyError):
            hunting.run(c, "../../etc/passwd")
    eng.dispose()
