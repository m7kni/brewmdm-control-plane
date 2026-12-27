-- Only the current, verified pairing may speak for the Mac. A scope poll
-- without the shared reader declaration removes the earlier observation.
CREATE TABLE mdm_patcher_shared_readers (
    enrolment_id uuid PRIMARY KEY REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    authentication_generation uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    correlation_id uuid NOT NULL,
    correlation_epoch uuid NOT NULL,
    resolution_id uuid,
    observed_at timestamptz NOT NULL
);

REVOKE ALL ON mdm_patcher_shared_readers FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON mdm_patcher_shared_readers TO brewmdm_app;
