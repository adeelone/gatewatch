# Gatewatch evaluation

**All results here come from a simulator.** No real login traffic was ever used. The numbers
describe how these rules behave against attacks and normal behaviour that I wrote myself, so
they test consistency with my own assumptions, not performance on production traffic.

Reproduce: `make eval` (held-out seeds, the published numbers) and `make tune` (tuning seeds).
The tables are byte-identical across runs. Only the commit hash in the header line changes
between commits. Re-run to check: `make eval > a.txt && make eval > b.txt && cmp a.txt b.txt`.

## Method

- **Simulator.** 14 simulated days, 500 users, 25 home cities, fixed seed. It makes normal
  traffic first (including hard negatives: a 40-user office behind one IP with a one-off SSO
  glitch day, password-manager misfires, forgotten-password bursts, flaky push apps, real
  travelers, VPN switching, phone replacement), then injects 3 attack episodes per rule. Labels
  go to a separate structure that no rule can import (a test enforces that).
- **Episodes per rule per run:** stuffing and spraying get `fast`, `slow`, `spread` (5 IPs);
  the other three get `fast`, `slow`, `fast`. `slow` and `spread` are the evasion variants.
- **Seeds.** Thresholds were chosen on seeds 1-20 ([docs/TUNING.md](TUNING.md) lists every
  candidate tried). The table below uses seeds 100-119, which were not used for any decision.
  The simulator was frozen before that run: its source hash is `4132a454a733`, identical at
  tuning time and at the final run.
- **Selection rule** (written before the first tuning run): highest recall among candidates
  with precision >= 0.8 and <= 0.5 false alerts per day. Impossible travel and MFA fatigue had
  no qualifying candidate, so for them I fell back to highest precision x recall. I added that
  fallback after seeing the failure, so it is not pre-registered.
- **Scoring.** An episode is caught if the matching rule alerts between the episode start and
  10 minutes after its end, on the same entity or citing one of the episode's events. An alert
  matching none of its own rule's episodes is a false positive, *unless* it fired on another
  rule's real attack traffic. Those are reported as "cross-fires", not false alerts. Time to
  detect runs from the first malicious event to the alert.
- **Baseline.** "Alert on any 5 failed logins in 10 minutes from one IP", untuned, graded
  against all stuffing and spraying episodes (120 per 20 runs).

## Final results (held-out seeds 100-119)

Seeds: heldout (100-119, 20 runs of 14 simulated days). Simulator 4132a454a733, commit e9c53ac.
All data is simulated.

| Rule | Episodes | Precision | Recall | Evasion recall | False alerts/day | TTD p50 (s) | TTD p95 (s) | Cross-fires |
|---|---|---|---|---|---|---|---|---|
| credential_stuffing | 60 | 1.00 | 1.00 | 1.00 | 0.00 | 99 | 184 | 0 |
| impossible_travel | 60 | 0.54 | 0.67 | 0.00 | 0.25 | 0 | 0 | 84 |
| mfa_fatigue | 60 | 0.75 | 0.67 | 0.00 | 0.08 | 194 | 209 | 0 |
| password_spraying | 60 | 0.93 | 1.00 | 1.00 | 0.17 | 1574 | 2962 | 280 |
| takeover_export | 60 | 0.92 | 1.00 | 1.00 | 0.02 | 1613 | 8820 | 0 |
| naive_baseline | 120 | 0.55 | 0.67 | 0.50 | 0.57 | 48 | 254 | 0 |

Recall by variant (fast is what the rule was built for; slow and spread are evasions):

| Rule | fast | slow | spread |
|---|---|---|---|
| credential_stuffing | 1.00 | 1.00 | 1.00 |
| impossible_travel | 1.00 | 0.00 | n/a |
| mfa_fatigue | 1.00 | 0.00 | n/a |
| password_spraying | 1.00 | 1.00 | 1.00 |
| takeover_export | 1.00 | 1.00 | n/a |
| naive_baseline | 1.00 | 0.50 | 0.50 |

## What tuning bought: the plan's starting thresholds on the same held-out seeds

Recall by variant (fast is what the rule was built for; slow and spread are evasions):

| Rule | fast | slow | spread |
|---|---|---|---|
| credential_stuffing | 1.00 | 0.00 | 0.35 |
| impossible_travel | 1.00 | 0.00 | n/a |
| mfa_fatigue | 1.00 | 0.00 | n/a |
| password_spraying | 1.00 | 0.00 | 0.00 |
| takeover_export | 1.00 | 0.00 | n/a |
| naive_baseline | 1.00 | 0.50 | 0.50 |

The starting guesses were poor on this simulator: impossible travel and MFA fatigue produced
over 11 false alerts a day each (I did not break those down, but the tuned runs point to VPN
switching and flaky push apps), and every rule missed every `slow` variant.

## What the numbers do not show

**Three rules reach evasion recall 1.00, and that overstates them.** Credential stuffing,
password spraying and takeover-then-export catch every `slow` and `spread` episode. The reason
is not that those rules are robust. The simulator's evasions are fixed attacks (for example 15
failures per 5 minutes, or 16 per IP across 5 IPs) and the tuner could see them in the tuning
seeds, so it lowered the thresholds until they were caught. The honest reading is that my
evasions were not adaptive. [tests/test_evasion_at_tuned_thresholds.py](../tests/test_evasion_at_tuned_thresholds.py)
shows the real picture: for every rule, traffic just under the shipped threshold is invisible
(a spread slightly wider, a speed slightly under 1200 km/h, one fewer MFA prompt, an export
1 MB under the limit). Any finite threshold has this gap. A fairer evasion test would
generate attacks against the tuned thresholds after tuning, which I did not build.

**Small samples.** Each variant has 20 episodes. A perfect 20 of 20 has a 95% confidence
interval of roughly 0.83 to 1.00, and no interval is reported anywhere else.

**The MFA threshold flatters itself.** The simulated flaky phone app produces bursts of at most
6 timeouts, and the tuned rule needs 8 prompts in 5 minutes. A real flaky app could do worse.

## Findings per rule

- **Credential stuffing** (T1110.004): precision 1.00, no false alerts. Tuned to 10 failures
  across 8 accounts, which also made it catch the simulated slow and spread attacks (see above).
  The spread variant uses either one hosting ASN or five different ones; the ASN grouping only
  helps in the first case.
- **Password spraying** (T1110.003): recall 1.00, but 0.17 false alerts per day. All 48 false
  alerts (checked by `scripts/analyze_false_alerts.py`) are the office SSO glitch: about a dozen
  real users failing once from one shared IP looks exactly like spraying. It also
  cross-fires 280 times on stuffing episodes, because a stuffing burst passes through the
  spraying threshold on its way to the stuffing one (not broken down further). Fix not built: suppress when the IP has many recent
  successes from the same accounts.
- **Impossible travel** (T1078): the weakest rule. Precision 0.54, evasion recall 0.00 (a proxy
  in the victim's own city is invisible by construction). Of its 69 false alerts, 52 are the
  *real* user's next login after an attacker logged in as them: the rule fires correctly on an
  attack, but late, outside the 10-minute scoring grace, so the scorer calls it false. The
  other 17 are travelers and VPN-like switching. The VPN allowlist is knowledge of the
  simulator's VPN ASNs. A deployment would need to maintain such a list.
- **MFA fatigue** (T1621): precision 0.75, recall 0.67. It never catches the `slow` variant,
  which paces prompts under the threshold. Its false alerts are bursts from flaky apps.
- **Takeover then export** (T1078/T1567): precision 0.92, 5 false alerts, all five verified as
  phone replacements where the user also exported over the 100 MB threshold (the plan's known
  blind spot). The p95 time to detect
  of 8820 s is the time until the export happens, because the rule only fires on the full sequence.

## Against the baseline

The naive rule scores precision 0.55, recall 0.67 and 0.57 false alerts per day against the
credential episodes. Stuffing scores 1.00 / 1.00 / 0.00 and spraying 0.93 / 1.00 / 0.17 on the
same three measures, so both beat it. The baseline is untuned, so part of that gap is just
tuning. Its evasion recall (0.50) is the share of slow and spread episodes that happen to
include 5 failures from one IP in 10 minutes.

## Not done

- No real-data replay (the Los Alamos stretch). Nothing here was tested on real traffic.
- No confidence intervals, no adaptive adversary, and one simulator written by the same person
  as the rules.
- The cloud deploy is not done, and Docker Compose was not run end to end in the environment
  this was built in (no Docker daemon). CI builds the image.
