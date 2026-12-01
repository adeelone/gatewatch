"""Saved hunting queries: plain SQL files, run read-only against the events table."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from sqlalchemy import Connection, text

SQL_DIR = Path(__file__).parent / "sql" / "hunting"


def names() -> list[str]:
    return sorted(p.stem for p in SQL_DIR.glob("*.sql"))


def run(conn: Connection, name: str) -> list[dict[str, Any]]:
    if name not in names():  # only saved queries run; the name is never used to build a path
        raise KeyError(name)
    rows = conn.execute(text((SQL_DIR / f"{name}.sql").read_text()))
    return [dict(r._mapping) for r in rows]


if __name__ == "__main__":
    import os

    from sqlalchemy import create_engine

    with create_engine(os.environ["DATABASE_URL"]).connect() as c:
        for row in run(c, sys.argv[1]):
            print(row)
