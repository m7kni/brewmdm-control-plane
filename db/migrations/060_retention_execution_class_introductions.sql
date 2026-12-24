-- brewmdm-migration: 060
-- from-digest: a263b49cbf84f275cf688f8445ea0270d29e7764f66045dd909683d450a9241a
-- to-digest: 15ec11ca795ee5db428bd41ab2f6bbdc7312df8d6246071e1da9b148a491e525
-- A configured retention parent must receipt every execution class that
-- existed when it was bound. A parent bound before a class was installed was
-- executed by a binary that could not select that class, so its completed
-- receipt set is valid without it. One immutable row per later-added class.
CREATE TABLE retention_execution_class_introductions (
    retention_class text PRIMARY KEY CHECK (retention_class IN ('ade-minimum-refusals')),
    introduced_at timestamptz NOT NULL CHECK (isfinite(introduced_at))
);

-- The ADE refusal class was installed by migration 059. Its ledger time is the
-- historical boundary; a missing 059 row violates NOT NULL and aborts the step.
INSERT INTO retention_execution_class_introductions (retention_class, introduced_at)
SELECT 'ade-minimum-refusals', (SELECT applied_at FROM brewmdm_schema_migrations WHERE id = '059');

REVOKE ALL ON retention_execution_class_introductions FROM PUBLIC;
GRANT SELECT ON retention_execution_class_introductions TO brewmdm_app;
