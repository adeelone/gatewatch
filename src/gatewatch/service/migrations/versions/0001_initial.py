"""Initial schema: eight tables, an api_keys table, the lab schema, and least-privilege roles."""

from alembic import op

revision = "0001"
down_revision = None

DDL = """
CREATE SCHEMA IF NOT EXISTS lab;

CREATE TABLE events (
  id text PRIMARY KEY,
  ts timestamptz NOT NULL,                      -- event time; windows use this
  received_at timestamptz NOT NULL DEFAULT now(), -- ingest time; retention uses this
  user_key text NOT NULL,                       -- keyed HMAC of the username, never the name
  src_ip text NOT NULL,
  asn bigint, country text, lat double precision, lon double precision,
  event_type text NOT NULL, outcome text NOT NULL, reason text,
  device_id text, user_agent text, mfa_method text, bytes_out bigint
);
CREATE INDEX events_user_ts ON events (user_key, ts);
CREATE INDEX events_ip_ts ON events (src_ip, ts);
CREATE INDEX events_received_at ON events (received_at);

CREATE TABLE alerts (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  rule_id text NOT NULL, rule_version int NOT NULL,
  severity text NOT NULL CHECK (severity IN ('low','medium','high','critical')),
  attack_id text NOT NULL, entity_key text NOT NULL,
  first_event_ts timestamptz NOT NULL, last_event_ts timestamptz NOT NULL,
  dedup_key text NOT NULL UNIQUE,
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','acked','closed')),
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX alerts_last_event_ts ON alerts (last_event_ts DESC);

-- evidence keeps event ids only (no FK) so the 30-day event purge never touches alert history
CREATE TABLE alert_evidence (
  alert_id bigint NOT NULL REFERENCES alerts(id),
  event_id text NOT NULL,
  position int NOT NULL,
  PRIMARY KEY (alert_id, position)
);

CREATE TABLE rules (
  id text NOT NULL, version int NOT NULL,
  attack_id text NOT NULL, severity text NOT NULL,
  params jsonb NOT NULL, enabled boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (id, version)
);

CREATE TABLE eval_runs (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  seed_set text NOT NULL, rule_versions jsonb NOT NULL,
  git_sha text NOT NULL, sim_version text,
  status text NOT NULL DEFAULT 'running' CHECK (status IN ('running','done','failed')),
  started_at timestamptz NOT NULL DEFAULT now(), finished_at timestamptz
);
CREATE TABLE eval_results (
  run_id bigint NOT NULL REFERENCES eval_runs(id), rule_id text NOT NULL,
  episodes int, tp int, fp int, fn int, crossfire int,
  precision double precision, recall double precision, evasion_recall double precision,
  ttd_p50_s double precision, ttd_p95_s double precision, fp_per_day double precision,
  PRIMARY KEY (run_id, rule_id)
);

CREATE TABLE api_keys (
  id text PRIMARY KEY,                -- public key id
  name text NOT NULL,
  scope text NOT NULL CHECK (scope IN ('ingest','read','triage','admin')),
  key_hash text NOT NULL,             -- sha256 of the secret part; the secret is shown once
  created_at timestamptz NOT NULL DEFAULT now(), revoked_at timestamptz
);

-- ground truth lives in its own schema; detectors and the API never read it
CREATE TABLE lab.ground_truth (
  episode_id text PRIMARY KEY, scenario_type text NOT NULL, variant text NOT NULL,
  entity_key text NOT NULL, start_ts timestamptz NOT NULL, end_ts timestamptz NOT NULL,
  seed int NOT NULL
);
CREATE TABLE lab.ground_truth_events (
  episode_id text NOT NULL REFERENCES lab.ground_truth(episode_id), event_id text NOT NULL,
  PRIMARY KEY (episode_id, event_id)
);

DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'gatewatch_app') THEN
    CREATE ROLE gatewatch_app LOGIN; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'gatewatch_retention') THEN
    CREATE ROLE gatewatch_retention LOGIN; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'gatewatch_eval') THEN
    CREATE ROLE gatewatch_eval LOGIN; END IF;
END $$;

GRANT USAGE ON SCHEMA public TO gatewatch_app, gatewatch_retention, gatewatch_eval;
-- the application role can add alerts and evidence but never delete or rewrite them
GRANT SELECT, INSERT ON events, alert_evidence, rules TO gatewatch_app;
GRANT SELECT, INSERT ON alerts TO gatewatch_app;
GRANT UPDATE (status) ON alerts TO gatewatch_app;
GRANT SELECT, INSERT ON eval_runs, eval_results TO gatewatch_app;
GRANT UPDATE (status, finished_at, sim_version) ON eval_runs TO gatewatch_app;
GRANT SELECT ON api_keys TO gatewatch_app;
-- only the retention job may delete events
GRANT SELECT, DELETE ON events TO gatewatch_retention;
-- only the evaluator reads or writes ground truth
GRANT USAGE ON SCHEMA lab TO gatewatch_eval;
GRANT SELECT, INSERT, DELETE ON ALL TABLES IN SCHEMA lab TO gatewatch_eval;
"""


def upgrade() -> None:
    op.execute(DDL)


def downgrade() -> None:
    raise NotImplementedError("forward-only migration")
