-- 001: initial schema. scripts/migrate.mjs runs each file once, in a transaction, while it
-- holds the migration advisory lock. IF NOT EXISTS keeps a manual re-run harmless too.

CREATE TABLE IF NOT EXISTS counter (
  id    integer PRIMARY KEY,
  value bigint  NOT NULL DEFAULT 0
);

INSERT INTO counter (id, value) VALUES (1, 0) ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS job_heartbeats (
  id      bigserial   PRIMARY KEY,
  release text        NOT NULL,
  ts      timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS job_heartbeats_ts_idx ON job_heartbeats (ts DESC);
