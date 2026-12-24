-- brewmdm-migration: 046
-- from-digest: 07f8ad6ee2afe96e2f326250b631d69efe89aa36f04d122c786a3d733a5f7609
-- to-digest: 9b81f35d5bda713e3388f7110249a512df01bfbab47efe74de16ca9034f49327
-- Explicit operator assertion of agent purpose, not package/signature attestation.
-- Keep generic enterprise delivery and its imperative verification model intact.
ALTER TABLE mdm_declarations DROP CONSTRAINT mdm_declarations_origin_check;
ALTER TABLE mdm_declarations ADD CONSTRAINT mdm_declarations_origin_check
    CHECK (origin IN ('operator', 'profile_route', 'status_subscription', 'agent_package'));
ALTER TABLE mdm_declarations ADD CONSTRAINT mdm_declarations_agent_package_origin_check
    CHECK ((origin = 'agent_package') = (identifier LIKE 'app.brewmdm.agent-package.%')
       AND (origin <> 'agent_package' OR declaration_type IN
           ('com.apple.configuration.package', 'com.apple.activation.simple')));

CREATE TABLE mdm_agent_package_deliveries (
    id uuid PRIMARY KEY,
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    authentication_generation uuid NOT NULL,
    route text NOT NULL CHECK (route IN ('command', 'declaration')),
    enterprise_delivery_id uuid UNIQUE REFERENCES mdm_enterprise_application_deliveries(id) ON DELETE RESTRICT,
    declaration_id uuid UNIQUE REFERENCES mdm_declarations(id) ON DELETE RESTRICT,
    manifest_url text NOT NULL UNIQUE CHECK (manifest_url LIKE 'https://%'),
    manifest bytea NOT NULL CHECK (octet_length(manifest) > 0 AND octet_length(manifest) <= 1048576),
    package_url text NOT NULL CHECK (package_url LIKE 'https://%'),
    package_sha256 bytea NOT NULL CHECK (octet_length(package_sha256) = 32),
    package_size bigint NOT NULL CHECK (package_size > 0),
    chunk_size integer CHECK (chunk_size > 0),
    chunk_sha256s jsonb NOT NULL CHECK (jsonb_typeof(chunk_sha256s) = 'array'),
    bundle_identifier text NOT NULL CHECK (length(bundle_identifier) > 0),
    expected_version text NOT NULL CHECK (length(expected_version) > 0),
    requested_at timestamptz NOT NULL,
    CHECK ((chunk_size IS NULL) = (chunk_sha256s = '[]'::jsonb)),
    CHECK ((route = 'command' AND enterprise_delivery_id IS NOT NULL AND declaration_id IS NULL)
        OR (route = 'declaration' AND enterprise_delivery_id IS NULL AND declaration_id IS NOT NULL))
);
-- This slice does not withdraw or revise an existing agent declaration. Refuse
-- a competing desired version for the same requested verification target.
CREATE UNIQUE INDEX mdm_agent_package_deliveries_native_target_idx
    ON mdm_agent_package_deliveries (enrolment_id, bundle_identifier) WHERE route = 'declaration';
CREATE INDEX mdm_agent_package_deliveries_enrolment_idx
    ON mdm_agent_package_deliveries (enrolment_id, requested_at DESC);
REVOKE ALL ON mdm_agent_package_deliveries FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_agent_package_deliveries TO brewmdm_app;
