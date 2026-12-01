"""Delete events older than the retention window (30 days by default), by ingest time."""

from __future__ import annotations

import os

from sqlalchemy import create_engine, text


def purge_events(url: str, days: int = 30) -> int:
    eng = create_engine(url)
    with eng.begin() as conn:
        res = conn.execute(
            text("DELETE FROM events WHERE received_at < now() - make_interval(days => :d)"),
            {"d": days},
        )
    eng.dispose()
    return res.rowcount


if __name__ == "__main__":
    n = purge_events(
        os.environ["RETENTION_DATABASE_URL"], int(os.environ.get("RETENTION_DAYS", 30))
    )
    print(f"deleted {n} events")
