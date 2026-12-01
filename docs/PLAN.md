# Gatewatch project plan (summary)

Gatewatch ingests login events, runs five code-defined detections mapped to
MITRE ATT&CK, and grades itself on labeled simulated attacks.

## What can honestly be claimed
- Built a detection engine with five rules mapped to ATT&CK, each with unit
  tests for positive, negative, boundary and evasion cases.
- Graded every rule on held-out labeled scenarios: precision, recall, false
  alerts per day, time to detect.
- Found and documented where each rule fails.
- Never claim real-traffic results, "production-grade", or "SIEM".

## Scope (version 1)
One product (a login service), one data type (auth events), five detections,
an honest evaluation. Out: real data, a general rule language (YAML holds
parameters, Python holds logic), ML detectors, case management, Kafka/Flink,
Kubernetes.

## Design decisions
1. Event time, not wall-clock time.
2. Pure engine: `evaluate(state, event) -> (state, alerts)` behind a state store.
3. Ground truth lives apart from events; detectors never read it.
4. Tune thresholds on seeds 1-20, publish numbers from seeds 100-119.
5. Every alert is explainable: dedup per rule+entity with cooldown, evidence ids.

## Rules
| Rule | ATT&CK | Fires when |
|---|---|---|
| Credential stuffing | T1110.004 | 20+ failures across 15+ accounts from one IP in 5 min |
| Password spraying | T1110.003 | 10+ accounts with 1-3 failures each from one IP or /24 in 60 min |
| Impossible travel | T1078 | Two successes >500 km apart at >900 km/h |
| Takeover then export | T1078, T1567 | New device/country, then password/MFA change within 30 min, then export >50 MB within 60 min |
| MFA fatigue | T1621 | 5+ denied/unanswered prompts in 10 min |

## Scoring
Episode caught if the matching rule alerts on that entity between start and
10 min after end. Unmatched alerts are false positives. Report precision,
recall, false alerts/day, time to detect (p50/p95), evasion recall, and a
naive baseline ("5 failed logins in 10 min").

## Definition of done
Five rules with fires/quiet/boundary/evasion tests; reproducible `make eval`;
held-out numbers in `docs/EVAL.md`; scoped keys, atomic rate limit, body caps
tested; `THREAT_MODEL.md` and `SECURITY.md`; CI with tests, Ruff, mypy,
CodeQL, gitleaks, pip-audit, npm audit; Docker Compose; README that says the
data is simulated and lists blind spots; clean full-history gitleaks scan.
