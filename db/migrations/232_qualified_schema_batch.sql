-- brewmdm-migration: 232
-- from-digest: 6eae20f13c7e91d117c9462e2a2e15906a02259809912b99c24b2f29d05923fa
-- to-digest: 9055c4a9873ab543701276ec29dc66183c27be6c371fe065e0a7ce3338024d5d

-- begin composed section: daily_fleet_trends
-- One observation per UTC day and dimension. Absence means unobserved, not zero.
CREATE TABLE daily_fleet_trends (
    day date NOT NULL,
    metric text NOT NULL,
    dimension text NOT NULL,
    count bigint NOT NULL CHECK (count >= 0),
    observed_at timestamptz NOT NULL,
    PRIMARY KEY (day, metric, dimension),
    CHECK (day = (observed_at AT TIME ZONE 'UTC')::date),
    CHECK (
        (metric = 'posture' AND dimension IN ('compliant', 'non-compliant', 'stale', 'unknown', 'evaluation-error')) OR
        (metric = 'liveness' AND dimension IN ('current', 'stale', 'never-seen', 'retired')) OR
        (metric = 'vulnerabilities' AND dimension = 'open')
    )
);

REVOKE ALL ON daily_fleet_trends FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON daily_fleet_trends TO brewmdm_app;

ALTER TABLE maintenance_domain_cursors
    DROP CONSTRAINT maintenance_domain_cursors_domain_check,
    ADD CONSTRAINT maintenance_domain_cursors_domain_check CHECK (domain IN (
        'retention', 'transient', 'invitation', 'quota', 'external_device_metadata', 'fleet_trends'
    ));

ALTER TABLE maintenance_domain_runs
    DROP CONSTRAINT maintenance_domain_runs_domain_check,
    ADD CONSTRAINT maintenance_domain_runs_domain_check CHECK (domain IN (
        'retention', 'transient', 'invitation', 'quota', 'external_device_metadata', 'fleet_trends'
    ));
-- end composed section: daily_fleet_trends
