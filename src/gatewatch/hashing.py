"""Keyed hashing so raw usernames never reach storage."""

from __future__ import annotations

import hashlib
import hmac
import unicodedata


def hash_username(username: str, key: bytes) -> str:
    """HMAC-SHA256 of the normalized, case-folded username, as hex."""
    if not key:
        raise ValueError("HMAC key must not be empty")
    norm = unicodedata.normalize("NFKC", username).strip().casefold()
    return hmac.new(key, norm.encode("utf-8"), hashlib.sha256).hexdigest()
