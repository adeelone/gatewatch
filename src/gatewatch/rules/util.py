from __future__ import annotations

from typing import Any


def prune(items: list[list[Any]], now: float, window_s: float) -> list[list[Any]]:
    """Keep entries newer than `window_s` seconds before `now`; index 0 is the timestamp.

    Strictly newer: an event exactly `window_s` old has already left the window.
    """
    return [i for i in items if now - i[0] < window_s]


def tail_ids(items: list[list[Any]], idx: int, limit: int = 50) -> tuple[str, ...]:
    """Evidence ids from the most recent entries, capped so alerts stay small."""
    return tuple(str(i[idx]) for i in items[-limit:])
