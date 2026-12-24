-- Rules are a current control-plane definition.  Their output is always an
-- append-only device_group_revision, never a mutable live membership query.
CREATE TABLE device_group_rules (
    group_id uuid PRIMARY KEY REFERENCES device_groups (id) ON DELETE CASCADE,
    rule jsonb NOT NULL CHECK (jsonb_typeof(rule) = 'object'),
    created_by_user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CHECK (updated_at >= created_at)
);

CREATE TABLE device_group_rule_evaluations (
    id uuid PRIMARY KEY,
    group_id uuid NOT NULL REFERENCES device_groups (id) ON DELETE CASCADE,
    rule_digest bytea NOT NULL CHECK (octet_length(rule_digest) = 32),
    trigger_kind text NOT NULL CHECK (trigger_kind IN ('on-demand', 'schedule')),
    triggered_by_user_id uuid REFERENCES users (id),
    matched_count bigint NOT NULL CHECK (matched_count >= 0),
    resulting_revision bigint,
    evaluated_at timestamptz NOT NULL,
    CHECK ((trigger_kind = 'on-demand') = (triggered_by_user_id IS NOT NULL))
    ,FOREIGN KEY (group_id, resulting_revision)
        REFERENCES device_group_revisions (group_id, revision)
);

CREATE INDEX device_group_rule_evaluations_group_time_idx
    ON device_group_rule_evaluations (group_id, evaluated_at DESC, id DESC);

REVOKE ALL ON device_group_rules, device_group_rule_evaluations FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE (rule, updated_at) ON device_group_rules TO brewmdm_app;
GRANT SELECT, INSERT ON device_group_rule_evaluations TO brewmdm_app;
