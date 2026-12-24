-- brewmdm-migration: 151
-- from-digest: 5752476099456c5b0cfea20321f6507cead49b4d97d3c1b2ef6493c859ca9b18
-- to-digest: 7095274742c7e5a8c2e9aa14728c98f16c657d963d9480644ad6a3721d28c54c

-- Library group assignment for saved checks and Apps and Books assets.
-- A saved check keeps the exact group revision it was assigned, so a later
-- membership change never moves a scheduled run; editing the assignment
-- freezes the group's then-current revision again. An Apps and Books asset
-- assignment records the intent that a group reaches the asset; it grants no
-- licence and sends nothing to Apple. Rows are retired with removed_at, never
-- deleted, so the assignment history stays.
CREATE TABLE vetted_command_group_targets (
    id uuid PRIMARY KEY,
    vetted_command_id uuid NOT NULL REFERENCES vetted_commands (id),
    group_id uuid NOT NULL,
    group_revision bigint NOT NULL CHECK (group_revision > 0),
    assigned_by_user_id uuid NOT NULL REFERENCES users (id),
    assigned_at timestamptz NOT NULL,
    removed_at timestamptz,
    CHECK (removed_at IS NULL OR removed_at >= assigned_at),
    FOREIGN KEY (group_id, group_revision) REFERENCES device_group_revisions (group_id, revision)
);
CREATE UNIQUE INDEX vetted_command_group_targets_active_idx
    ON vetted_command_group_targets (vetted_command_id, group_id) WHERE removed_at IS NULL;

CREATE TABLE mdm_apps_books_group_assignments (
    id uuid PRIMARY KEY,
    unit_id uuid NOT NULL REFERENCES mdm_apps_books_units (id),
    adam_id text NOT NULL CHECK (adam_id <> ''),
    pricing_param text NOT NULL CHECK (pricing_param <> ''),
    group_id uuid NOT NULL REFERENCES device_groups (id),
    assigned_by_user_id uuid NOT NULL REFERENCES users (id),
    assigned_at timestamptz NOT NULL,
    removed_at timestamptz,
    CHECK (removed_at IS NULL OR removed_at >= assigned_at)
);
CREATE UNIQUE INDEX mdm_apps_books_group_assignments_active_idx
    ON mdm_apps_books_group_assignments (unit_id, adam_id, pricing_param, group_id) WHERE removed_at IS NULL;

REVOKE ALL ON vetted_command_group_targets, mdm_apps_books_group_assignments FROM PUBLIC;
GRANT SELECT, INSERT ON vetted_command_group_targets, mdm_apps_books_group_assignments TO brewmdm_app;
GRANT UPDATE (removed_at) ON vetted_command_group_targets, mdm_apps_books_group_assignments TO brewmdm_app;
