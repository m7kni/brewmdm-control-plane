-- Per-rule posture results beside the device verdict (#1570). The posture
-- sweep records each rule's state for the verdict it records in
-- posture_verdict_states, so a device group can target a device whose rule is
-- failing from the same evaluation the verdict came from. Only rule states are
-- kept: no reason, evidence or fact value. Nothing acts on a rule state.
CREATE TABLE posture_rule_result_states (
    enrolment_id uuid NOT NULL REFERENCES posture_verdict_states(enrolment_id) ON DELETE CASCADE,
    rule_id text NOT NULL CHECK (rule_id ~ '^[a-z][a-z0-9-]{0,62}$'),
    state text NOT NULL CHECK (state IN ('compliant', 'non-compliant', 'stale', 'unknown', 'excepted', 'not-applicable', 'switched-off', 'evaluation-error')),
    changed_at timestamptz NOT NULL CHECK (isfinite(changed_at)),
    PRIMARY KEY (enrolment_id, rule_id)
);

REVOKE ALL ON posture_rule_result_states FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON posture_rule_result_states TO brewmdm_app;
GRANT UPDATE (state, changed_at) ON posture_rule_result_states TO brewmdm_app;

-- When a device last reported custom attributes (#1570). Values are upserted
-- one by one, so a report that omits a value, or carries none, leaves the old
-- row behind; this record is what makes that row stale to a device group rule
-- and proves that collection is present on the device.
CREATE TABLE custom_attribute_reports (
    device_id uuid PRIMARY KEY REFERENCES managed_endpoints(id),
    collected_at timestamptz NOT NULL CHECK (isfinite(collected_at)),
    accepted_at timestamptz NOT NULL CHECK (isfinite(accepted_at))
);

REVOKE ALL ON custom_attribute_reports FROM PUBLIC;
GRANT SELECT, INSERT ON custom_attribute_reports TO brewmdm_app;
GRANT UPDATE (collected_at, accepted_at) ON custom_attribute_reports TO brewmdm_app;
