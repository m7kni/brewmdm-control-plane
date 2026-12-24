-- brewmdm-migration: 231
-- from-digest: 4e3afc0b9c859b9c7205a6a96f0b59390280dc5078d37e8575d7ee25cbf16f06
-- to-digest: 6eae20f13c7e91d117c9462e2a2e15906a02259809912b99c24b2f29d05923fa

-- begin composed section: preauthorized_recovery_closure
-- Keep the completed use, claim and group revision as historical provenance.
-- Closing recovery detaches only the live endpoint reference. device_id keeps
-- the exact historical identity alongside the existing claim and key IDs.
ALTER TABLE preauthorized_enrollment_authorization_uses
    ADD COLUMN recovery_closed_at timestamptz,
    DROP CONSTRAINT preauthorized_enrollment_authorization_uses_placement_check,
    ADD CONSTRAINT preauthorized_enrollment_authorization_uses_placement_check CHECK (
        (target_group_id IS NOT NULL AND (target_group_revision IS NOT NULL) = (endpoint_id IS NOT NULL OR recovery_closed_at IS NOT NULL))
        OR (target_group_id IS NULL AND target_group_revision IS NULL)
    ),
    ADD CONSTRAINT preauthorized_enrollment_authorization_uses_recovery_check CHECK (
        recovery_closed_at IS NULL OR (
            isfinite(recovery_closed_at) AND recovery_closed_at >= consumed_at
            AND state = 'consumed' AND endpoint_id IS NULL
            AND claim_id IS NOT NULL AND device_id IS NOT NULL AND key_id IS NOT NULL
        )
    );
GRANT UPDATE (recovery_closed_at) ON preauthorized_enrollment_authorization_uses TO brewmdm_app;

-- Keep the old endpoint identity and the binding to the successor, but not a
-- live FK to an endpoint whose recovery has ended.
ALTER TABLE preauthorized_enrollment_repair_links
    ADD COLUMN historical_old_endpoint_id uuid,
    ADD CONSTRAINT preauthorized_enrollment_repair_links_endpoint_check CHECK (
        old_endpoint_id IS NULL OR historical_old_endpoint_id IS NULL
    );
GRANT UPDATE (old_endpoint_id, historical_old_endpoint_id) ON preauthorized_enrollment_repair_links TO brewmdm_app;
CREATE INDEX preauthorized_enrollment_repair_links_endpoint_idx
    ON preauthorized_enrollment_repair_links (old_endpoint_id) WHERE old_endpoint_id IS NOT NULL;
-- end composed section: preauthorized_recovery_closure

-- begin composed section: apple_business_optional_activation_lock
-- Apple can return an observed device detail without an explicit lock state.
-- Keep requiring an observation time for known lock state, and a state for type.
ALTER TABLE apple_business_org_devices
    DROP CONSTRAINT apple_business_org_devices_check3,
    ADD CONSTRAINT apple_business_lock_observed_check
        CHECK (activation_lock_locked IS NULL OR detail_observed_at IS NOT NULL),
    ADD CONSTRAINT apple_business_lock_type_has_state_check
        CHECK (activation_lock_type IS NULL OR activation_lock_locked IS NOT NULL);
-- end composed section: apple_business_optional_activation_lock

-- begin composed section: mdm_package_catalogue_archive_source
-- A wrapper records how the exact inner PKG was obtained, never where a device
-- should fetch it. Keep only the final origin and the two fingerprints, not
-- the requested URL or any redirect path or query.
ALTER TABLE mdm_package_catalogue_revisions
    ADD COLUMN archive_download_origin text,
    ADD COLUMN archive_requested_url_sha256 bytea,
    ADD COLUMN archive_sha256 bytea,
    ADD CONSTRAINT mdm_package_catalogue_revisions_archive_source_check CHECK (
        num_nonnulls(archive_download_origin, archive_requested_url_sha256, archive_sha256) = 0
        OR (num_nonnulls(archive_download_origin, archive_requested_url_sha256, archive_sha256) = 3
            AND source_url IS NULL
            AND octet_length(archive_download_origin) <= 2048
            AND archive_download_origin COLLATE "C" ~ '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$'
            AND octet_length(archive_requested_url_sha256) = 32
            AND octet_length(archive_sha256) = 32)
    );
-- end composed section: mdm_package_catalogue_archive_source

-- begin composed section: oidc_email_preassignments
-- A pending match is not an identity. It is consumed in the same transaction
-- as creating the ordinary issuer/subject binding and minting its session.
CREATE TABLE oidc_email_preassignments (
    user_id uuid PRIMARY KEY REFERENCES users(id),
    connection_id uuid NOT NULL REFERENCES oidc_connections(id),
    issuer text NOT NULL CHECK (issuer <> ''),
    email_blind_index bytea NOT NULL CHECK (octet_length(email_blind_index) = 32),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) > 0),
    tag bytea NOT NULL CHECK (octet_length(tag) = 16),
    UNIQUE (connection_id, issuer, email_blind_index)
);

REVOKE ALL ON oidc_email_preassignments FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON oidc_email_preassignments TO brewmdm_app;
-- end composed section: oidc_email_preassignments

-- begin composed section: mdm_catalogue_assignment_prerequisites
-- Install prerequisites are immutable parts of the standing assignment.
ALTER TABLE mdm_package_catalogue_assignments
    ADD COLUMN prerequisite_item_id uuid REFERENCES mdm_package_catalogue_items(id),
    ADD COLUMN minimum_os_version text,
    ADD CONSTRAINT mdm_catalogue_assignment_not_its_own_prerequisite CHECK (prerequisite_item_id <> item_id),
    ADD CONSTRAINT mdm_catalogue_assignment_minimum_os_version CHECK (minimum_os_version ~ '^[0-9]+(\.[0-9]+)*$');

CREATE INDEX mdm_catalogue_assignments_live_prerequisites_idx
    ON mdm_package_catalogue_assignments(item_id, prerequisite_item_id)
    WHERE withdrawn_at IS NULL AND prerequisite_item_id IS NOT NULL;
-- end composed section: mdm_catalogue_assignment_prerequisites

-- begin composed section: catalogue_presentation
-- Presentation is independent of installer identity, admission and revisions.
CREATE TABLE mdm_package_catalogue_presentation (
    item_id uuid PRIMARY KEY REFERENCES mdm_package_catalogue_items(id) ON DELETE CASCADE,
    description text NOT NULL DEFAULT '',
    category text NOT NULL DEFAULT '',
    icon_png bytea,
    updated_by_user_id uuid NOT NULL REFERENCES users(id),
    updated_at timestamptz NOT NULL
);
REVOKE ALL ON mdm_package_catalogue_presentation FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE (description, category, icon_png, updated_by_user_id, updated_at)
    ON mdm_package_catalogue_presentation TO brewmdm_app;
-- end composed section: catalogue_presentation

-- begin composed section: api_token_rotation
-- A rotation shortens the old token's lifetime. Record it separately from
-- both issuance of the replacement and any explicit revocation.
ALTER TABLE api_token_audit_events DROP CONSTRAINT api_token_audit_events_operation_check;
ALTER TABLE api_token_audit_events ADD CONSTRAINT api_token_audit_events_operation_check CHECK (
    operation IN ('mint', 'use', 'revoke') OR (operation = 'rotate' AND actor_kind = 'browser-user')
);
-- end composed section: api_token_rotation
