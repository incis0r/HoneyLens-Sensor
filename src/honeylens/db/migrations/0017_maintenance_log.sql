-- 0017_maintenance_log -- What the maintenance jobs did to the store, kept in the store.
--
-- Retention drops a whole month of archived events with one DROP TABLE. It has always logged
-- that, in the journal — and on two sensors the journal is capped at 500 MB, which is less
-- than a day, so by the time anyone asked where October's archive went (3.6 million rows on
-- one sensor) the line was gone. Where the stack runs under a system account the line is also
-- not where `journalctl --user` looks. "Did last night's reprocess finish?" had the same
-- answer: read a journal per host and hope it still reaches back.
--
-- One row per thing a job did that cannot be undone or that someone will ask about later:
-- a partition dropped (with how many rows and bytes went), a retention run, a reprocess run
-- with its outcome, a wait for another job. Small, append-only, queryable across the fleet
-- with scripts/fleet_query.sh. Nothing reads it to make a decision; it is a record.
--
-- Not subject to retention: a year of nightly rows is a few thousand rows.

CREATE TABLE IF NOT EXISTS maintenance_log (
    id      BIGSERIAL    PRIMARY KEY,
    ts      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    job     TEXT         NOT NULL,          -- 'db-retention', 'auto-backfill', …
    action  TEXT         NOT NULL,          -- 'drop-partition', 'run', 'skipped', …
    object  TEXT,                           -- what it was done to: a table name, a fingerprint
    rows    BIGINT,                         -- rows affected, where that means something
    bytes   BIGINT,                         -- bytes freed or touched, where known
    detail  JSONB        NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_maintenance_log_ts ON maintenance_log (ts DESC);
CREATE INDEX IF NOT EXISTS idx_maintenance_log_job ON maintenance_log (job, ts DESC);
