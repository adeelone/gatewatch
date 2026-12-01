"""Break down held-out false alerts by likely cause, to check the explanations in docs/EVAL.md."""

from __future__ import annotations

from collections import Counter

from gatewatch.eval.runner import HELDOUT_SEEDS, cached_sim, replay
from gatewatch.eval.scoring import GRACE_S
from gatewatch.rules.registry import load_rules
from gatewatch.sim.cities import VPN_ASNS

counts: dict[str, Counter[str]] = {}
for seed in HELDOUT_SEEDS:
    sim = cached_sim(seed)
    ev = {e.id: e for e in sim.events}
    owned = {ep.scenario_type for ep in sim.truth.episodes}
    ep_by_entity: dict[str, list] = {}
    for ep in sim.truth.episodes:
        ep_by_entity.setdefault(ep.entity_key, []).append(ep)
    all_ev = {i: ep for ep in sim.truth.episodes for i in ep.event_ids}
    for a in replay(sim, load_rules()):
        own = [e for e in sim.truth.episodes if e.scenario_type == a.rule_id]
        matched = any(
            e.start_ts <= a.last_event_ts <= e.end_ts + GRACE_S
            and (a.entity_key == e.entity_key or set(e.event_ids) & set(a.evidence))
            for e in own
        )
        other = any(
            e.start_ts <= a.last_event_ts <= e.end_ts + GRACE_S
            and (a.entity_key == e.entity_key or set(e.event_ids) & set(a.evidence))
            for e in sim.truth.episodes
        )
        if matched or other:
            continue
        evid = [ev[i] for i in a.evidence if i in ev]
        victim_eps = ep_by_entity.get(a.entity_key, [])
        if any(i in all_ev for i in a.evidence):
            cause = "real user's next login after an attacker login (late alert on a real attack)"
        elif victim_eps and any(e.end_ts < a.last_event_ts <= e.end_ts + 86400 for e in victim_eps):
            cause = "victim's next real login/action within 24h after an attack episode"
        elif victim_eps:
            cause = "user was an attack victim at another time"
        elif any(e.asn in VPN_ASNS for e in evid):
            cause = "VPN egress"
        elif any(e.reason == "sso_error" for e in evid):
            cause = "office SSO glitch (shared IP)"
        elif a.rule_id == "takeover_export":
            cause = "new device/country + credential change + big export (phone replacement)"
        elif a.rule_id == "mfa_fatigue":
            cause = "burst of unanswered push prompts (flaky app)"
        elif a.rule_id == "impossible_travel":
            cause = "two logins far apart (traveler, VPN or proxy)"
        else:
            cause = "other"
        counts.setdefault(a.rule_id, Counter())[cause] += 1

for rule, c in sorted(counts.items()):
    print(f"\n{rule}: {sum(c.values())} false alerts over {len(HELDOUT_SEEDS)} runs")
    for cause, n in c.most_common():
        print(f"  {n:4d}  {cause}")
