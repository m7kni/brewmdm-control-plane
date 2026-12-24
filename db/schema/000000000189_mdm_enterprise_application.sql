-- An acknowledgement to InstallEnterpriseApplication only confirms that the
-- device accepted validation. Verification remains a separate inventory fact.
CREATE TABLE mdm_enterprise_application_deliveries (
    id uuid PRIMARY KEY,
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    command_uuid varchar(255) NOT NULL UNIQUE CHECK (length(command_uuid) > 0),
    manifest_url text NOT NULL CHECK (manifest_url LIKE 'https://%'),
    manifest bytea NOT NULL CHECK (octet_length(manifest) > 0 AND octet_length(manifest) <= 1048576),
    package_url text NOT NULL CHECK (package_url LIKE 'https://%'),
    package_sha256 bytea NOT NULL CHECK (octet_length(package_sha256) = 32),
    package_size bigint NOT NULL CHECK (package_size > 0),
    chunk_size integer,
    chunk_sha256s jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(chunk_sha256s) = 'array'),
    bundle_identifier text NOT NULL CHECK (length(bundle_identifier) > 0),
    expected_version text NOT NULL CHECK (length(expected_version) > 0),
    requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    acknowledged_at timestamptz,
    verified_at timestamptz,
    verification_state text NOT NULL DEFAULT 'pending' CHECK (verification_state IN ('pending', 'acknowledged', 'installed', 'not-installed')),
    verification_command_id uuid REFERENCES mdm_commands(id) ON DELETE RESTRICT,
    verification_deadline timestamptz,
    verification_attempts integer NOT NULL DEFAULT 0 CHECK (verification_attempts BETWEEN 0 AND 3),
    CHECK ((chunk_size IS NULL) = (chunk_sha256s = '[]'::jsonb)),
    CHECK ((verification_state = 'pending') = (acknowledged_at IS NULL)),
    CHECK ((verification_state IN ('acknowledged', 'installed', 'not-installed')) = (acknowledged_at IS NOT NULL)),
    CHECK ((verification_state IN ('installed', 'not-installed')) = (verified_at IS NOT NULL))
);

CREATE INDEX mdm_enterprise_application_deliveries_enrolment_idx
    ON mdm_enterprise_application_deliveries (enrolment_id, requested_at DESC);

REVOKE ALL ON mdm_enterprise_application_deliveries FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE (acknowledged_at, verified_at, verification_state, verification_command_id, verification_deadline, verification_attempts)
    ON mdm_enterprise_application_deliveries TO brewmdm_app;
