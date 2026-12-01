"""Demo: one simulated credential-stuffing burst, re-stamped to 'now' with a fresh attacker."""

from __future__ import annotations

import random
import time
import uuid
from datetime import UTC, datetime

from gatewatch.eval.runner import cached_sim
from gatewatch.models import Event


def stuffing_episode() -> list[Event]:
    sim = cached_sim(3, 14, 200)
    ep = next(
        e
        for e in sim.truth.episodes
        if e.scenario_type == "credential_stuffing" and e.variant == "fast"
    )
    by_id = {e.id: e for e in sim.events}
    src = sorted((by_id[i] for i in ep.event_ids), key=lambda e: e.ts)
    shift = time.time() - src[0].epoch
    run = uuid.uuid4().hex[:8]
    rng = random.Random()  # noqa: S311  (a fresh attacker address per click, not a secret)
    ip = f"198.18.{rng.randrange(1, 250)}.{rng.randrange(2, 250)}"
    asn = 4_200_091_000 + rng.randrange(1000)
    return [
        e.model_copy(
            update={
                "id": f"demo-{run}-{i}",
                "ts": datetime.fromtimestamp(e.epoch + shift, UTC),
                "src_ip": ip,
                "asn": asn,
            }
        )
        for i, e in enumerate(src)
    ]
