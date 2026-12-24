-- brewmdm-migration: 141
-- from-digest: 545116b55a6b2258352337cc266910142fe255f8d70b58fc65cd3e627a3a1967
-- to-digest: 92ddb7cbadd765408cc95bc9095867ddbf56630d294856ccd15313b8c520365a

-- Custom roles (#1094; design slice S4 of #253,
-- docs/design/custom-rbac-and-sensitive-access-audit.md section 5).
--
-- A custom role is a named, revisioned capability set. It retires and is never
-- removed: brewmdm_app has no DELETE on custom_roles. Built-in roles stay
-- literals in users.role, so every structural Owner predicate is unchanged;
-- 'custom' plus a non-null custom_role_id is the only new shape.
--
-- name is NFKC-normalised and its length in code points is bounded by the
-- pinned protocol accesscontrol limit customRoleNameMaximumCodePoints; the
-- schema test reads that bound from the protocol package, so a protocol change
-- fails it until this CHECK follows. name_fold is the case-folded confusable
-- skeleton the application computes; the database refuses the reserved
-- built-in names and a second live role with the same fold. The live-role
-- count bound (liveCustomRolesMaximum) belongs to the role administration
-- slice, which takes the locks that make a count meaningful.
CREATE TABLE custom_roles (
    id uuid PRIMARY KEY,
    name text NOT NULL CHECK (name IS NFKC NORMALIZED AND char_length(name) BETWEEN 1 AND 64),
    name_fold text NOT NULL CHECK (name_fold <> ''),
    revision bigint NOT NULL CHECK (revision > 0),
    retired_at timestamptz,
    retired_by_user_id uuid REFERENCES users (id),
    created_by_user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL,
    updated_by_user_id uuid NOT NULL REFERENCES users (id),
    updated_at timestamptz NOT NULL,
    CONSTRAINT custom_roles_retirement_check CHECK ((retired_at IS NULL) = (retired_by_user_id IS NULL)),
    CONSTRAINT custom_roles_reserved_name_check CHECK (name_fold NOT IN ('owner', 'admin', 'operator', 'auditor', 'custom'))
);

CREATE UNIQUE INDEX custom_roles_live_name_idx ON custom_roles (name_fold) WHERE retired_at IS NULL;

-- The grantable vocabulary, closed: exactly authz.Grantable(). Preset-only and
-- Owner-reserved capabilities are unrepresentable here, and the resolver also
-- intersects with authz.Grantable() when it reads a role.
CREATE TABLE custom_role_capabilities (
    role_id uuid NOT NULL REFERENCES custom_roles (id),
    capability text NOT NULL CONSTRAINT custom_role_capabilities_capability_check CHECK (capability IN (
        'access.read', 'audit.read', 'brew-configuration.manage',
        'brew-configuration.read', 'catalogue.requests.manage', 'catalogue.requests.read',
        'commands.read', 'commands.run', 'conformance.read',
        'custom-attributes.manage', 'custom-attributes.read', 'device-groups.manage',
        'device-groups.read', 'device.destructive', 'endpoint.update.manage',
        'endpoint.update.read', 'fleet.metadata.manage', 'fleet.metadata.read',
        'fleet.metadata.redact', 'fleet.read', 'fleet.ring.manage',
        'fleet.ring.read', 'governance.read', 'mdm.location.read',
        'mdm.lost-mode.manage', 'operations.cancel', 'operations.create',
        'operations.read', 'policy.read', 'reports.manage',
        'reports.read', 'vetted-commands.run', 'vulnerabilities.read'
    )),
    PRIMARY KEY (role_id, capability)
);

REVOKE ALL ON custom_roles, custom_role_capabilities FROM PUBLIC;
GRANT SELECT, INSERT ON custom_roles TO brewmdm_app;
GRANT UPDATE (name, name_fold, revision, retired_at, retired_by_user_id, updated_by_user_id, updated_at)
    ON custom_roles TO brewmdm_app;
GRANT SELECT, INSERT, DELETE ON custom_role_capabilities TO brewmdm_app;

-- A user holds a built-in role, or 'custom' with exactly one custom role.
-- Adding a nullable column and checks rewrites no existing row.
ALTER TABLE users
    DROP CONSTRAINT users_role_check,
    ADD CONSTRAINT users_role_check CHECK (role IN ('owner', 'admin', 'operator', 'auditor', 'custom')),
    ADD COLUMN custom_role_id uuid REFERENCES custom_roles (id) ON DELETE RESTRICT,
    ADD CONSTRAINT users_custom_role_check CHECK ((role = 'custom') = (custom_role_id IS NOT NULL));

-- Invitations, their receipts and their email deliveries get the same value,
-- reference and biconditional. Until the assignment slice brings the subset
-- rule, no custom invitation may exist: the creator role ceiling
-- (000000001037) admits any non-Owner role for an Admin, so each
-- *_custom_role_pending_check refuses 'custom' for every creator. The
-- assignment slice drops these four checks when it adds the subset rule.
ALTER TABLE invitations
    DROP CONSTRAINT invitations_invited_role_check,
    ADD CONSTRAINT invitations_invited_role_check CHECK (invited_role IN ('owner', 'admin', 'operator', 'auditor', 'custom')),
    ADD COLUMN custom_role_id uuid REFERENCES custom_roles (id) ON DELETE RESTRICT,
    ADD CONSTRAINT invitations_custom_role_check CHECK ((invited_role = 'custom') = (custom_role_id IS NOT NULL)),
    ADD CONSTRAINT invitations_custom_role_pending_check CHECK (invited_role <> 'custom');

ALTER TABLE invitation_creation_receipts
    DROP CONSTRAINT invitation_creation_receipts_invited_role_check,
    ADD CONSTRAINT invitation_creation_receipts_invited_role_check CHECK (invited_role IN ('owner', 'admin', 'operator', 'auditor', 'custom')),
    ADD COLUMN custom_role_id uuid REFERENCES custom_roles (id) ON DELETE RESTRICT,
    ADD CONSTRAINT invitation_creation_receipts_custom_role_check CHECK ((invited_role = 'custom') = (custom_role_id IS NOT NULL)),
    ADD CONSTRAINT invitation_creation_receipts_custom_role_pending_check CHECK (invited_role <> 'custom');

ALTER TABLE invitation_acceptance_receipts
    DROP CONSTRAINT invitation_acceptance_receipts_accepted_role_check,
    ADD CONSTRAINT invitation_acceptance_receipts_accepted_role_check CHECK (accepted_role IN ('owner', 'admin', 'operator', 'auditor', 'custom')),
    ADD COLUMN custom_role_id uuid REFERENCES custom_roles (id) ON DELETE RESTRICT,
    ADD CONSTRAINT invitation_acceptance_receipts_custom_role_check CHECK ((accepted_role = 'custom') = (custom_role_id IS NOT NULL)),
    ADD CONSTRAINT invitation_acceptance_receipts_custom_role_pending_check CHECK (accepted_role <> 'custom');

ALTER TABLE invitation_email_deliveries
    DROP CONSTRAINT invitation_email_deliveries_invited_role_check,
    ADD CONSTRAINT invitation_email_deliveries_invited_role_check CHECK (invited_role IN ('owner', 'admin', 'operator', 'auditor', 'custom')),
    ADD COLUMN custom_role_id uuid REFERENCES custom_roles (id) ON DELETE RESTRICT,
    ADD CONSTRAINT invitation_email_deliveries_custom_role_check CHECK ((invited_role = 'custom') = (custom_role_id IS NOT NULL)),
    ADD CONSTRAINT invitation_email_deliveries_custom_role_pending_check CHECK (invited_role <> 'custom');
