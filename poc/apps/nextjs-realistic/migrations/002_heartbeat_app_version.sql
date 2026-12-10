-- 002: expand-only, backward compatible.
-- A nullable column without a default is a catalog-only change (no table rewrite, the lock is
-- held for milliseconds). Releases built before 002 never mention the column, so they keep
-- working against the migrated schema, and rolling the app back needs no down-migration.
-- Dropping or renaming the column later would be a separate "contract" migration, shipped
-- only after no running release reads it.

ALTER TABLE job_heartbeats ADD COLUMN IF NOT EXISTS app_version text;
