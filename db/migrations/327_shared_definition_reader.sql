-- brewmdm-migration: 327
-- from-digest: 20301d42318a8cab34d2cbb7e59a912a44cd5c20dfa5cefd0f8595b7b0c66f8e
-- to-digest: da60c041a107ca18d8cde73ca1b75a08f3205ee71e60d56120630abf9ae342b9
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
