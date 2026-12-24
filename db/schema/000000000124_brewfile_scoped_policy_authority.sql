-- Scoped Brewfile baselines remain immutable policy_baselines, but their
-- selectors do not advance the singleton fleet fallback. Priority is one
-- durable value per group; activations snapshot it with the pinned revision.
CREATE TABLE device_group_brewfile_priorities (
    group_id uuid PRIMARY KEY REFERENCES device_groups (id),
    priority integer NOT NULL,
    assigned_by_user_id uuid NOT NULL REFERENCES users (id),
    assigned_at timestamptz NOT NULL
);

ALTER TABLE brewfiles
    ADD COLUMN target_device_id uuid REFERENCES managed_endpoints (id),
    ADD COLUMN target_group_priority integer,
    ADD CONSTRAINT brewfiles_one_selector CHECK (
        target_device_id IS NULL OR target_group_id IS NULL
    ),
    ADD CONSTRAINT brewfiles_group_priority CHECK (
        (target_group_id IS NULL AND target_group_priority IS NULL)
        OR (target_group_id IS NOT NULL AND target_group_priority IS NOT NULL)
    );

CREATE TABLE policy_scoped_activations (
    baseline_revision bigint PRIMARY KEY REFERENCES policy_baselines (revision),
    selector_kind text NOT NULL CHECK (selector_kind IN ('device', 'group')),
    endpoint_id uuid REFERENCES managed_endpoints (id),
    group_id uuid REFERENCES device_groups (id),
    group_revision bigint,
    group_priority integer,
    activated_at timestamptz NOT NULL,
    CHECK (
        (selector_kind = 'device' AND endpoint_id IS NOT NULL AND group_id IS NULL AND group_revision IS NULL AND group_priority IS NULL)
        OR
        (selector_kind = 'group' AND endpoint_id IS NULL AND group_id IS NOT NULL AND group_revision IS NOT NULL AND group_priority IS NOT NULL)
    )
    ,FOREIGN KEY (group_id, group_revision) REFERENCES device_group_revisions (group_id, revision)
);

CREATE INDEX policy_scoped_activations_device_revision_idx
    ON policy_scoped_activations (endpoint_id, baseline_revision DESC)
    WHERE selector_kind = 'device';
CREATE INDEX policy_scoped_activations_group_revision_idx
    ON policy_scoped_activations (group_id, baseline_revision DESC)
    WHERE selector_kind = 'group';

REVOKE ALL ON device_group_brewfile_priorities, policy_scoped_activations FROM PUBLIC;
GRANT SELECT, INSERT ON device_group_brewfile_priorities, policy_scoped_activations TO brewmdm_app;
GRANT SELECT, UPDATE (target_device_id, target_group_priority) ON brewfiles TO brewmdm_app;
