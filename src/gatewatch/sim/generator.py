from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass
from pathlib import Path

from gatewatch.models import Event
from gatewatch.sim.attacks import inject_attacks
from gatewatch.sim.background import Builder, assign_life_events, generate_background, make_users
from gatewatch.sim.labels import GroundTruth


def sim_version() -> str:
    """Hash of the simulator's own source, stored with every evaluation run."""
    h = hashlib.sha256()
    for p in sorted(Path(__file__).parent.glob("*.py")):
        h.update(p.name.encode())
        h.update(p.read_bytes())
    return h.hexdigest()[:12]


@dataclass
class SimResult:
    seed: int
    days: int
    events: list[Event]
    truth: GroundTruth
    version: str


def simulate(seed: int, days: int = 14, n_users: int = 500) -> SimResult:
    """Background traffic first, then injected attacks. The same seed gives identical output."""
    # separate random streams so changing one phase never shifts another
    bg = random.Random(f"{seed}:background")
    b = Builder(seed)
    users = make_users(bg, n_users)
    assign_life_events(bg, users, days)
    generate_background(b, bg, users, days)
    truth = GroundTruth()
    inject_attacks(b, random.Random(f"{seed}:attacks"), users, days, truth)
    return SimResult(seed, days, b.events(), truth, sim_version())
