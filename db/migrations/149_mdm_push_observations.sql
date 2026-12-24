-- brewmdm-migration: 149
-- from-digest: 3200acfefd1697e894f103e9bf9623f011e9d735d3620a93707d148fd492bd39
-- to-digest: 5498579dd3a0cd077c51ffd8b2e856c8d3547ec833477efe0b5b91a9a1412750

-- Latest provider reply for a covered enrolment. An absent row means no reply was observed.
CREATE TABLE mdm_push_observations (
    enrolment_id uuid PRIMARY KEY REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    outcome text NOT NULL,
    reason_class text,
    observed_at timestamptz NOT NULL,
    CHECK ((outcome IN ('accepted', 'certificate_alarm') AND reason_class IS NULL)
        OR (outcome = 'rejected' AND reason_class IS NOT NULL AND reason_class IN ('token_dead', 'routing', 'transient', 'other')))
);

REVOKE ALL ON mdm_push_observations FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_push_observations TO brewmdm_app;
GRANT UPDATE (outcome, reason_class, observed_at) ON mdm_push_observations TO brewmdm_app;
