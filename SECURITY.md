# Security

Gatewatch is a portfolio project that runs on simulated data. It has no production deployment
and no real users, so there is nothing to disclose responsibly about live systems. If you find
a flaw in the code, please open a private security advisory on the repository (GitHub's
"Report a vulnerability") instead of a public issue.

## What is built (each item has a test)

- **Scoped API keys** (`ingest`, `read`, `triage`, `admin`), shown once, stored as SHA-256
  hashes, compared in constant time. A scope check runs on every route.
- **Flood limits:** atomic per-key rate limit in Redis, 1 MB body cap, 500-event batch cap.
- **Personal data:** usernames become keyed HMAC hashes on arrival; a password field is rejected
  with 422; events are deleted after 30 days.
- **Tamper resistance:** the application database role cannot delete or rewrite alerts or
  evidence. Ground truth is in a separate schema it cannot read.
- **Input handling:** strict models, parameterized SQL, rejected control characters, structured
  JSON logs that never include bodies or keys.
- **Browser:** strict CSP, locked CORS, API key held in memory only.
- **Build:** pinned dependencies, non-root image, CI with tests, Ruff, mypy, CodeQL, gitleaks,
  `pip-audit` and `npm audit`.

The full per-component analysis, including the gaps, is in [THREAT_MODEL.md](THREAT_MODEL.md).

## Secrets

All secrets come from environment variables (see `.env.example`). Nothing secret is committed.
API keys are created with `python -m gatewatch.service.keys` (or
`docker compose run --rm keys ...`); the secret is printed once and cannot be recovered. To
revoke a key, set `revoked_at` on its row in `api_keys` as the owner role.

## Known limitations

No TLS termination, no key rotation or expiry, failed logins are not rate limited, Redis has no
password, triage is not attributed to a person, and Actions are pinned by tag rather than SHA.
