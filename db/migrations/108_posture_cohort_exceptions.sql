-- brewmdm-migration: 108
-- from-digest: 873859889574b5c59085dcbb6e3d5d01ab113ade4b68bfac9fafceef0b5aca14
-- to-digest: b5031bd53da4a824541c8ea61e6f35e0fc8ecffeff28ddb7bfce0589da9d0388

-- Cohort posture exceptions. An Owner may set one posture rule of one policy
-- aside for a cohort, a static device group, until a stated expiry. The grant
-- pins the group revision current at grant time. When a verdict is read the
-- exception applies only while that pinned revision is still the group's
-- current revision and the group is still static, and only to an enrolment that
-- is a member of the pinned revision: directly (an enrolment member) or through
-- the one verified correlation of its device channel to an active agent endpoint
-- member, where that agent is correlated to no other channel. A later revision
-- ends the exception's effect; membership is never inferred otherwise. Like a device
-- exception, a cohort exception carries no fact value and no free text, its
-- revocation is one-way, and a verdict that honours it still shows the observed
-- state; nothing acts on a verdict.
CREATE TABLE posture_cohort_exceptions (
    id uuid PRIMARY KEY,
    group_id uuid NOT NULL REFERENCES device_groups(id),
    group_revision bigint NOT NULL CHECK (group_revision > 0),
    policy_id text NOT NULL CHECK (policy_id ~ '^[a-z][a-z0-9-]{0,62}$'),
    rule_id text NOT NULL CHECK (rule_id ~ '^[a-z][a-z0-9-]{0,62}$'),
    granted_by uuid NOT NULL REFERENCES users(id),
    granted_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_by uuid REFERENCES users(id),
    revoked_at timestamptz,
    CHECK (expires_at > granted_at),
    CHECK ((revoked_by IS NULL) = (revoked_at IS NULL)),
    CHECK (revoked_at IS NULL OR revoked_at >= granted_at),
    FOREIGN KEY (group_id, group_revision) REFERENCES device_group_revisions (group_id, revision)
);

CREATE INDEX posture_cohort_exceptions_group_idx ON posture_cohort_exceptions (group_id, policy_id, rule_id, expires_at);
CREATE INDEX posture_cohort_exceptions_live_idx ON posture_cohort_exceptions (expires_at) WHERE revoked_at IS NULL;

-- Only the revocation columns change, and only from unset to set (fragment
-- 1080's function reads nothing but the revocation column).
CREATE TRIGGER posture_cohort_exceptions_revoke_once BEFORE UPDATE ON posture_cohort_exceptions
    FOR EACH ROW EXECUTE FUNCTION posture_exceptions_revoke_once();

REVOKE ALL ON posture_cohort_exceptions FROM PUBLIC;
GRANT SELECT, INSERT ON posture_cohort_exceptions TO brewmdm_app;
GRANT UPDATE (revoked_by, revoked_at) ON posture_cohort_exceptions TO brewmdm_app;

-- A cohort exception's grant and revocation reuse the closed
-- posture.exception.granted and posture.exception.revoked facts, so the shared
-- audit constraints (which already admit both events) are untouched. Only the
-- posture exception check from fragment 1080 is replaced: a device fact keeps
-- exactly its prior shape, and a cohort fact adds scope "cohort", its subject
-- being the device group.
ALTER TABLE audit_events DROP CONSTRAINT audit_events_posture_exception_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_posture_exception_check CHECK (
    event_type NOT IN ('posture.exception.granted', 'posture.exception.revoked') OR ((
        actor_user_id IS NOT NULL
        AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND jsonb_typeof(data) = 'object'
        AND (data -> 'schemaVersion') = '1'::jsonb
        AND jsonb_typeof(data -> 'exceptionId') = 'string'
        AND (data ->> 'exceptionId') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND jsonb_typeof(data -> 'policyId') = 'string' AND (data ->> 'policyId') ~ '^[a-z][a-z0-9-]{0,62}$'
        AND jsonb_typeof(data -> 'ruleId') = 'string' AND (data ->> 'ruleId') ~ '^[a-z][a-z0-9-]{0,62}$'
        AND (NOT (data ? 'scope') OR (data -> 'scope') = '"cohort"'::jsonb)
        AND CASE event_type
            WHEN 'posture.exception.granted' THEN
                (data ?& ARRAY['schemaVersion', 'exceptionId', 'policyId', 'ruleId', 'expiresAt'])
                AND ((data - ARRAY['schemaVersion', 'scope', 'exceptionId', 'policyId', 'ruleId', 'expiresAt']) = '{}'::jsonb)
                AND jsonb_typeof(data -> 'expiresAt') = 'string'
                AND (data ->> 'expiresAt') ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z$'
            WHEN 'posture.exception.revoked' THEN
                (data ?& ARRAY['schemaVersion', 'exceptionId', 'policyId', 'ruleId'])
                AND ((data - ARRAY['schemaVersion', 'scope', 'exceptionId', 'policyId', 'ruleId']) = '{}'::jsonb)
            ELSE false
        END
    ) IS TRUE)
) NOT VALID;

-- A device whose inputs could not be read has the evaluation-error verdict.
-- It is recorded like stale and unknown: never decisive, so it neither starts
-- nor ends a non-compliance transition.
ALTER TABLE posture_verdict_states DROP CONSTRAINT posture_verdict_states_state_check;
ALTER TABLE posture_verdict_states ADD CONSTRAINT posture_verdict_states_state_check
    CHECK (state IN ('compliant', 'non-compliant', 'stale', 'unknown', 'evaluation-error'));
