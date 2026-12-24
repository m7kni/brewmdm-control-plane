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
