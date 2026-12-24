-- brewmdm-migration: 154
-- from-digest: 0186b1cd843e29d7f0cd54fda65a3091f6c52358d69b67581bd49727bbdcc477
-- to-digest: 7423a1589aad3ac095aeca5286a2220186afd292a85d843df67d285cdc492e25

-- Compliance check policies (#1590). An Owner names a policy for one platform,
-- picks which of that platform's existing posture checks it requires, and
-- assigns it to static device groups. A device in no assigned group keeps the
-- platform default (every check). A device in several assigned groups is held to
-- the union of their checks, each check once.
--
-- A policy's checks and its group assignment are one immutable revision. Every
-- change (rename, new checks, new groups, retirement) appends a revision and
-- moves current_revision, so the revision a verdict used can always be read
-- back. compliance_check_policy_groups is the live assignment the evaluator
-- joins; it always equals the current revision's group_ids.
CREATE TABLE compliance_check_policies (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    name text NOT NULL CHECK (name = btrim(name) AND char_length(name) BETWEEN 1 AND 80),
    platform text NOT NULL CHECK (platform IN ('macos', 'ios')),
    current_revision integer NOT NULL CHECK (current_revision > 0),
    created_by_user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL CHECK (isfinite(created_at)),
    updated_at timestamptz NOT NULL CHECK (isfinite(updated_at) AND updated_at >= created_at),
    retired_at timestamptz CHECK (retired_at IS NULL OR isfinite(retired_at))
);
CREATE UNIQUE INDEX compliance_check_policies_name_idx
    ON compliance_check_policies (platform, lower(name)) WHERE retired_at IS NULL;

CREATE TABLE compliance_check_policy_revisions (
    policy_id uuid NOT NULL REFERENCES compliance_check_policies (id),
    revision integer NOT NULL CHECK (revision > 0),
    name text NOT NULL CHECK (name = btrim(name) AND char_length(name) BETWEEN 1 AND 80),
    rule_ids text[] NOT NULL CHECK (cardinality(rule_ids) BETWEEN 1 AND 64),
    group_ids uuid[] NOT NULL CHECK (cardinality(group_ids) <= 64),
    platform_policy_version integer NOT NULL CHECK (platform_policy_version > 0),
    retired boolean NOT NULL,
    changed_by_user_id uuid NOT NULL REFERENCES users (id),
    changed_at timestamptz NOT NULL CHECK (isfinite(changed_at)),
    PRIMARY KEY (policy_id, revision),
    CHECK (NOT retired OR cardinality(group_ids) = 0)
);

CREATE TABLE compliance_check_policy_groups (
    policy_id uuid NOT NULL REFERENCES compliance_check_policies (id),
    group_id uuid NOT NULL REFERENCES device_groups (id),
    PRIMARY KEY (policy_id, group_id)
);
CREATE INDEX compliance_check_policy_groups_group_idx ON compliance_check_policy_groups (group_id);

REVOKE ALL ON compliance_check_policies, compliance_check_policy_revisions, compliance_check_policy_groups FROM PUBLIC;
GRANT SELECT, INSERT ON compliance_check_policies, compliance_check_policy_revisions TO brewmdm_app;
GRANT UPDATE (name, current_revision, updated_at, retired_at) ON compliance_check_policies TO brewmdm_app;
GRANT SELECT, INSERT, DELETE ON compliance_check_policy_groups TO brewmdm_app;
