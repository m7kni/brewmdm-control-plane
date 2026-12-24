-- SCIM bearer material is write-only: only a domain-separated digest is
-- persisted. Rotation retires the prior digest before activating the next.
CREATE TABLE scim_bearer_credentials (
    id uuid PRIMARY KEY,
    token_digest bytea NOT NULL UNIQUE CHECK (octet_length(token_digest) = 32),
    state text NOT NULL CHECK (state IN ('active', 'retired')),
    created_at timestamptz NOT NULL,
    retired_at timestamptz,
    CHECK ((state = 'active') = (retired_at IS NULL))
);
CREATE UNIQUE INDEX scim_bearer_credentials_one_active_idx ON scim_bearer_credentials ((state)) WHERE state = 'active';

-- external_id is the stable SCIM identifier and correlates to the existing
-- OIDC subject. Provisioning never creates a parallel human identity.
CREATE TABLE scim_identities (
    id uuid PRIMARY KEY,
    external_id text NOT NULL UNIQUE CHECK (external_id <> ''),
    user_name text NOT NULL CHECK (user_name <> ''),
    user_id uuid NOT NULL UNIQUE REFERENCES users(id),
    oidc_identity_id uuid NOT NULL UNIQUE REFERENCES oidc_identities(id),
    active boolean NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deactivated_at timestamptz,
    CHECK (active = (deactivated_at IS NULL))
);

-- This local mapping is the sole role authority. Owner is absent from the
-- database vocabulary, making an owner grant unrepresentable rather than a
-- configurable refusal.
CREATE TABLE scim_group_role_mappings (
    external_group_id text PRIMARY KEY CHECK (external_group_id <> ''),
    role text NOT NULL CHECK (role IN ('admin', 'operator', 'auditor')),
    configured_by_user_id uuid NOT NULL REFERENCES users(id),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL
);

CREATE TABLE scim_groups (
    external_group_id text PRIMARY KEY REFERENCES scim_group_role_mappings(external_group_id),
    display_name text NOT NULL CHECK (display_name <> ''),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL
);

CREATE TABLE scim_group_memberships (
    external_group_id text NOT NULL REFERENCES scim_groups(external_group_id) ON DELETE CASCADE,
    scim_identity_id uuid NOT NULL REFERENCES scim_identities(id),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (external_group_id, scim_identity_id)
);

-- Every accepted provisioning or local configuration action records actor,
-- subject, outcome and a digest of the canonical non-secret action details.
CREATE TABLE scim_provisioning_audit_events (
    id uuid PRIMARY KEY,
    actor_kind text NOT NULL CHECK (actor_kind IN ('browser-user', 'scim-credential')),
    actor_id uuid NOT NULL,
    operation text NOT NULL CHECK (operation IN ('credential.rotate', 'mapping.set', 'user.upsert', 'user.deactivate', 'group.replace', 'group.delete')),
    subject_id text NOT NULL CHECK (subject_id <> ''),
    outcome text NOT NULL CHECK (outcome IN ('changed', 'no-op', 'refused')),
    details_digest bytea NOT NULL CHECK (octet_length(details_digest) = 32),
    occurred_at timestamptz NOT NULL
);

CREATE INDEX scim_provisioning_audit_occurred_idx ON scim_provisioning_audit_events (occurred_at, id);

REVOKE ALL ON scim_bearer_credentials, scim_identities, scim_group_role_mappings, scim_groups, scim_group_memberships, scim_provisioning_audit_events FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON scim_bearer_credentials, scim_identities, scim_group_role_mappings, scim_groups, scim_group_memberships TO brewmdm_app;
GRANT DELETE ON scim_groups, scim_group_memberships TO brewmdm_app;
GRANT SELECT, INSERT ON scim_provisioning_audit_events TO brewmdm_app;
