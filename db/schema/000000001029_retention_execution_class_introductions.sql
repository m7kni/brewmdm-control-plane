-- A configured retention parent must receipt every execution class that
-- existed when it was bound. A parent bound before a class was installed was
-- executed by a binary that could not select that class, so its completed
-- receipt set is valid without it. One immutable row per later-added class.
CREATE TABLE retention_execution_class_introductions (
    retention_class text PRIMARY KEY CHECK (retention_class IN ('ade-minimum-refusals')),
    introduced_at timestamptz NOT NULL CHECK (isfinite(introduced_at))
);

INSERT INTO retention_execution_class_introductions (retention_class, introduced_at)
VALUES ('ade-minimum-refusals', clock_timestamp());

REVOKE ALL ON retention_execution_class_introductions FROM PUBLIC;
GRANT SELECT ON retention_execution_class_introductions TO brewmdm_app;
