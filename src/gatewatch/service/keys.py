"""Scoped API keys. A key looks like `gw.<id>.<secret>`; only sha256(secret) is stored.

The secret is shown once, at creation. Verification looks the key up by its public id and
compares hashes with a constant-time comparison.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import secrets
from dataclasses import dataclass

from sqlalchemy import Engine, create_engine, text

SCOPES = ("ingest", "read", "triage", "admin")
_DUMMY_HASH = hashlib.sha256(b"dummy").hexdigest()


@dataclass(frozen=True)
class Principal:
    key_id: str
    scope: str

    def allows(self, required: str) -> bool:
        return self.scope == required or self.scope == "admin"


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def create_key(admin: Engine, name: str, scope: str) -> str:
    if scope not in SCOPES:
        raise ValueError(f"scope must be one of {SCOPES}")
    key_id = secrets.token_hex(4)
    secret = secrets.token_urlsafe(32)
    with admin.begin() as c:
        c.execute(
            text("INSERT INTO api_keys (id, name, scope, key_hash) VALUES (:i,:n,:s,:h)"),
            {"i": key_id, "n": name, "s": scope, "h": hash_secret(secret)},
        )
    return f"gw.{key_id}.{secret}"


def authenticate(app: Engine, token: str | None) -> Principal | None:
    """Return the key's principal, or None for anything missing, malformed, wrong or revoked."""
    parts = (token or "").split(".")
    if len(parts) != 3 or parts[0] != "gw" or len(parts[1]) != 8 or len(parts[2]) > 100:
        return None
    _, key_id, secret = parts
    with app.connect() as c:
        row = c.execute(
            text("SELECT scope, key_hash, revoked_at FROM api_keys WHERE id = :i"), {"i": key_id}
        ).first()
    stored = row.key_hash if row else _DUMMY_HASH  # same work whether or not the id exists
    ok = hmac.compare_digest(hash_secret(secret), stored)
    if not ok or row is None or row.revoked_at is not None:
        return None
    return Principal(key_id, row.scope)


def main() -> None:
    ap = argparse.ArgumentParser(description="Create an API key (printed once).")
    ap.add_argument("--name", required=True)
    ap.add_argument("--scope", required=True, choices=SCOPES)
    args = ap.parse_args()
    url = os.environ.get("ADMIN_DATABASE_URL") or os.environ["DATABASE_URL"]
    print(create_key(create_engine(url), args.name, args.scope))


if __name__ == "__main__":
    main()
