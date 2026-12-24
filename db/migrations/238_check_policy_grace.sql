-- brewmdm-migration: 238
-- from-digest: 1b0e161a9ff0c8079cf73af40f967658ddbb404a9c6748833d4ec8abdc5a6e78
-- to-digest: 735e7a9c746d3b38b071b8b7708bb13a34a9a77270a7b6420f2f7f4a3795c763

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
