# Gatewatch

A small account-protection platform. It ingests login events, runs five detections written as
code, raises alerts tagged with MITRE ATT&CK techniques, and grades itself against labeled
attack replays.

> **All data is simulated.** Gatewatch has never seen real traffic or real customers. Every
> number below describes how the rules behave on the built-in simulator, which I wrote, not on
> production logins. It is not a SIEM and not production-grade.

## What it does

```mermaid
flowchart LR
  C[client] -->|POST /v1/events<br/>scoped key, rate limit, caps| API
  API -->|hash username, validate| Q[(Redis queue)]
  Q --> W[worker: rule engine]
  W <-->|rule state| S[(Redis state)]
  W -->|events, alerts, evidence| PG[(Postgres)]
  PG --> API2[alert API]
  API2 --> UI[React page]
  SIM[simulator] -->|same engine, no network| EV[evaluator]
  EV -->|scores vs labels| R[docs/EVAL.md]
```

The evaluator skips the network and feeds simulated events straight into the same engine the
service uses (a test checks both produce identical alerts). Ground-truth labels live apart from
events and no rule can import them.

| Rule | ATT&CK | Fires when (tuned values in `src/gatewatch/rules/*.yaml`) |
|---|---|---|
| Credential stuffing | T1110.004 | many failures across many accounts from one IP or ASN in 5 minutes |
| Password spraying | T1110.003 | few failures on each of many accounts from one IP or /24 in an hour |
| Impossible travel | T1078 | two successful logins too far apart for the elapsed time |
| Takeover then export | T1078, T1567 | new device or country, then a credential change, then a large export |
| MFA fatigue | T1621 | a burst of denied or unanswered push prompts |

YAML holds parameters; Python holds logic. Every window uses event time, so the evaluator can
replay 14 days of traffic in about a second and the same seed always gives the same result.
Each rule has tests for firing, staying quiet, the exact boundary, and a deliberate evasion.

## Results, honestly

Held-out seeds 100-119 (the simulator was frozen, and thresholds were tuned on seeds 1-20 only):

| Rule | Precision | Recall | Evasion recall | False alerts/day | TTD p50 (s) |
|---|---|---|---|---|---|
| credential_stuffing | 1.00 | 1.00 | 1.00 | 0.00 | 99 |
| password_spraying | 0.93 | 1.00 | 1.00 | 0.17 | 1574 |
| takeover_export | 0.92 | 1.00 | 1.00 | 0.02 | 1613 |
| mfa_fatigue | 0.75 | 0.67 | 0.00 | 0.08 | 194 |
| impossible_travel | 0.54 | 0.67 | 0.00 | 0.25 | 0 |
| naive baseline (5 failures / 10 min) | 0.55 | 0.67 | 0.50 | 0.57 | 48 |

**Read [docs/EVAL.md](docs/EVAL.md) before trusting any of this.** The three 1.00 evasion
scores are an artifact: the simulator's "evasions" were fixed attacks that the tuner could see,
so it set thresholds low enough to catch them. Traffic just under the shipped thresholds is
invisible to every rule (`tests/test_evasion_at_tuned_thresholds.py`). The weakest rules are
impossible travel (a proxy in the victim's own city is invisible) and MFA fatigue (slow pacing).

## Known blind spots

- Botnets spread over many ASNs and slow sprays stay under per-IP and per-network thresholds.
- Impossible travel trusts IP geolocation, so VPNs and mobile carriers need an allowlist.
- An attacker who waits past the takeover windows, or a user who replaces a phone and exports a
  lot, defeats or triggers the takeover rule.
- A shared office IP with a bad morning looks like password spraying.
- Thresholds were chosen on the same simulator that scores them. See `docs/EVAL.md`.

## Run it

Needs Python 3.12 and, for the full stack, Postgres 16, Redis and Node 22.

```bash
make install        # venv from the pinned lockfile
make check          # Ruff, mypy, pytest (service tests need TEST_* variables, see Makefile)
make eval           # reproduce the published table (about 30 seconds)
```

With Docker (Compose is validated but was not run end to end where this was built):

```bash
cp .env.example .env     # then fill in the passwords and USERNAME_HMAC_KEY
docker compose up --build
make keys NAME=me SCOPE=admin      # prints an API key once
```

Open http://localhost:8000, paste the admin key, start an evaluation with
`POST /v1/eval/runs` (`{"seed_set": "smoke"}`), and use the page's replay button to watch a
credential-stuffing alert appear (the worker must be running).

## API

| Endpoint | Scope | Purpose |
|---|---|---|
| `POST /v1/events` | ingest | one event or a batch of up to 500; returns 202 |
| `GET /v1/alerts`, `GET /v1/alerts/{id}` | read | filter by severity, rule, status, time; alert with its evidence in time order |
| `PATCH /v1/alerts/{id}` | triage | set status to `acked` or `closed` |
| `GET /v1/rules` | read | rule versions and parameters |
| `POST /v1/eval/runs`, `GET /v1/eval/runs/{id}`, `GET /v1/eval/runs/latest` | admin | start and read evaluations |
| `POST /v1/demo/replay` | admin | queue one simulated stuffing burst |
| `GET /healthz`, `/readyz`, `/metrics` | none | liveness, readiness, Prometheus |

Three saved SQL hunting queries live in `src/gatewatch/service/sql/hunting/` (`make hunt Q=...`).

## Security

Scoped hashed API keys, atomic rate limit, body and batch caps, keyed-hash usernames, 30-day
retention, a database role that cannot delete alerts, strict CSP and CORS, non-root image, and CI
with CodeQL, gitleaks, `pip-audit` and `npm audit`. Details and gaps: [THREAT_MODEL.md](THREAT_MODEL.md),
[SECURITY.md](SECURITY.md).

## Layout

```
src/gatewatch/engine    pure event-time engine, state-store interface
src/gatewatch/rules     five rules + YAML parameters
src/gatewatch/sim       seeded simulator and ground-truth labels
src/gatewatch/eval      scoring, baseline, tuner, CLI
src/gatewatch/service   FastAPI app, worker, Redis, keys, migrations, hunting SQL
web/                    React + TypeScript page
docs/                   EVAL.md, TUNING.md, PLAN.md
```

## Not done

No cloud deploy, no real-data replay (the Los Alamos dataset), no confidence intervals, no
adaptive-adversary evaluation. See [docs/EVAL.md](docs/EVAL.md#not-done). AI use is described in
[AI-USE.md](AI-USE.md).
