# How AI was used in this project

**This repository was written by an AI coding assistant (Claude, in a Claude Code session) at
the repository owner's request, working from the owner's project plan.** Nearly all of the
code, tests and documentation were produced that way.

## What the assistant did

- Wrote the simulator, engine, five rules, evaluator, API, worker, dashboard, Docker and CI files,
  and the documents in this repository.
- Ran the checks itself (Ruff, mypy, pytest against a real Postgres and Redis, a headless
  browser against the dashboard, `pip-audit`, `npm audit`) and fixed what failed.
- Found two real bugs through its own tests: alert dedup keys that collided in Postgres, and a
  NUL byte that passed validation and crashed the worker's insert (found by the fuzz test).
- Reported results as they came out, including the weak rules, and flagged where its own
  numbers overstate robustness (see [docs/EVAL.md](docs/EVAL.md)).

## What the assistant could not do

- It cannot run Docker here, so the Compose stack is validated but not run end to end.
- It does not know what the owner has personally reviewed or understood.

## What I checked by hand (owner to complete)

<!-- Fill this in honestly before making the repository public. Examples of what an
interviewer may ask about: the rule thresholds, the scoring definition, the atomic
rate limiter, the database grants, why evasion recall for three rules is 1.00 and why that is
misleading. List only what you actually read, ran or changed yourself. -->

- [ ] ...
