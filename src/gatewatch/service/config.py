"""Settings come from environment variables only. Nothing secret is stored in code."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    database_url: str  # least-privilege application role
    admin_database_url: str  # migrations, key management
    redis_url: str
    hmac_key: bytes
    cors_origins: tuple[str, ...] = ()
    rate_limit_per_minute: int = 600
    max_body_bytes: int = 1_000_000
    max_batch: int = 500
    max_queue: int = 200_000
    retention_days: int = 30
    eval_database_url: str | None = None  # evaluator role: writes lab ground truth

    @classmethod
    def from_env(cls) -> Settings:
        key = os.environ.get("USERNAME_HMAC_KEY", "")
        if len(key) < 32:
            raise RuntimeError("USERNAME_HMAC_KEY must be set to at least 32 characters")
        db = os.environ["DATABASE_URL"]
        return cls(
            database_url=db,
            admin_database_url=os.environ.get("ADMIN_DATABASE_URL", db),
            redis_url=os.environ.get("REDIS_URL", "redis://localhost:6379/0"),
            hmac_key=key.encode(),
            cors_origins=tuple(o for o in os.environ.get("CORS_ORIGINS", "").split(",") if o),
            eval_database_url=os.environ.get("EVAL_DATABASE_URL"),
            rate_limit_per_minute=int(os.environ.get("RATE_LIMIT_PER_MINUTE", "600")),
        )
