-- Existing policies keep their immediate failure behaviour.
ALTER TABLE compliance_check_policy_revisions
    ADD COLUMN grace_days integer NOT NULL DEFAULT 0 CHECK (grace_days >= 0);

-- A sweep remembers when the current failure episode began, even when newer
-- observations replace its evidence or an exception temporarily hides it.
CREATE TABLE posture_grace_starts (
    enrolment_id uuid REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    endpoint_id uuid REFERENCES managed_endpoints(id) ON DELETE CASCADE,
    rule_id text NOT NULL,
    first_failed_at timestamptz NOT NULL CHECK (isfinite(first_failed_at)),
    CHECK (num_nonnulls(enrolment_id, endpoint_id) = 1),
    UNIQUE NULLS NOT DISTINCT (enrolment_id, endpoint_id, rule_id)
);

CREATE INDEX posture_grace_starts_endpoint ON posture_grace_starts (endpoint_id) WHERE endpoint_id IS NOT NULL;

REVOKE ALL ON posture_grace_starts FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON posture_grace_starts TO brewmdm_app;
