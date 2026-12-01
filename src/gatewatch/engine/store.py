"""State-store interface. Redis backs it in the service, a dict in tests and evaluation.

Values must be JSON-serializable so both backends hold exactly the same data.
"""

from __future__ import annotations

from typing import Any, Protocol

JSON = dict[str, Any]


class StateStore(Protocol):
    def get(self, key: str) -> JSON | None: ...

    def set(self, key: str, value: JSON, ttl_s: int | None = None) -> None: ...

    def delete(self, key: str) -> None: ...


class DictStore:
    """In-memory store. TTLs are ignored: rules prune their own windows by event time."""

    def __init__(self) -> None:
        self._data: dict[str, JSON] = {}

    def get(self, key: str) -> JSON | None:
        return self._data.get(key)

    def set(self, key: str, value: JSON, ttl_s: int | None = None) -> None:
        self._data[key] = value

    def delete(self, key: str) -> None:
        self._data.pop(key, None)

    def __len__(self) -> int:
        return len(self._data)
