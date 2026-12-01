from __future__ import annotations

import os
from pathlib import Path

from alembic import command
from alembic.config import Config
from psycopg import sql
from sqlalchemy import Engine, create_engine
from sqlalchemy.engine import make_url

ROLE_PASSWORD_ENV = {
    "gatewatch_app": "APP_DB_PASSWORD",
    "gatewatch_retention": "RETENTION_DB_PASSWORD",
    "gatewatch_eval": "EVAL_DB_PASSWORD",
}


def make_engine(url: str) -> Engine:
    return create_engine(url, pool_pre_ping=True, pool_size=10, max_overflow=10)


def migrate(admin_url: str) -> None:
    """Apply migrations, then set role passwords from the environment (never from code)."""
    cfg = Config()
    cfg.set_main_option("script_location", str(Path(__file__).parent / "migrations"))
    cfg.set_main_option("sqlalchemy.url", admin_url.replace("%", "%%"))
    command.upgrade(cfg, "head")
    eng = create_engine(admin_url)
    with eng.begin() as conn:
        raw = conn.connection.dbapi_connection
        assert raw is not None
        for role, env in ROLE_PASSWORD_ENV.items():
            pw = os.environ.get(env)
            if pw:
                # ALTER ROLE takes no bind parameters, so let the driver quote the literal
                stmt = sql.SQL("ALTER ROLE {} PASSWORD {}").format(
                    sql.Identifier(role), sql.Literal(pw)
                )
                raw.execute(stmt.as_string(raw))  # type: ignore[arg-type]
    eng.dispose()


def url_for_role(admin_url: str, role: str, password: str | None) -> str:
    return make_url(admin_url).set(username=role, password=password).render_as_string(False)


if __name__ == "__main__":
    migrate(os.environ.get("ADMIN_DATABASE_URL") or os.environ["DATABASE_URL"])
