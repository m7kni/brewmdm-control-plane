-- brewmdm-migration: 297
-- from-digest: 7d22ac98bfd589e66f1a9d3be3db1f2bbf68d41703339e5ca1e53c70ff515851
-- to-digest: 69835dc0d4ec8c06b24a8dc479250c4ade130e3d5a8f14e677068b76d07c262b
-- m7kni/brewmdm-linux-agent#61: record which platform and key custody an enrolment
-- names, so a Linux claim can be stored exactly and never read as a Mac. Linux
-- enrolment itself stays refused by the server.
--
-- There are two custody rows, each a whole: macos with
-- system-keychain-root-helper/v1 under /opt/homebrew, and linux with
-- root-key-file-root-signer/v1 under /home/linuxbrew/.linuxbrew.

-- A version 2 initiation names no platform and always means macOS, which is what
-- every stored claim is. Only version 3 can name Linux. The defaults belong to
-- version 2, so a writer that names Linux custody alone is refused.
ALTER TABLE device_enrollment_claims
    ADD COLUMN platform text NOT NULL DEFAULT 'macos',
    ADD COLUMN initiation_version smallint NOT NULL DEFAULT 2,
    DROP CONSTRAINT device_enrollment_claims_device_identity_custody_check,
    ADD CONSTRAINT device_enrollment_claims_device_identity_custody_check CHECK (
        (platform = 'macos' AND device_identity_custody = 'system-keychain-root-helper/v1')
        OR (platform = 'linux' AND device_identity_custody = 'root-key-file-root-signer/v1')),
    ADD CONSTRAINT device_enrollment_claims_initiation_version_check CHECK (
        initiation_version = 3 OR (initiation_version = 2 AND platform = 'macos'));
GRANT SELECT (platform, initiation_version), INSERT (platform, initiation_version)
    ON device_enrollment_claims TO brewmdm_app;

-- One platform for each token. Existing tokens stay macOS.
ALTER TABLE preauthorized_enrollment_authorizations
    DROP CONSTRAINT preauthorized_enrollment_authorizations_platform_check,
    ADD CONSTRAINT preauthorized_enrollment_authorizations_platform_check
        CHECK (platform IN ('macos', 'linux')),
    DROP CONSTRAINT preauthorized_enrollment_authoriz_device_identity_custody_check,
    ADD CONSTRAINT preauthorized_enrollment_authorizations_custody_pair_check CHECK (
        (platform = 'macos' AND device_identity_custody = 'system-keychain-root-helper/v1')
        OR (platform = 'linux' AND device_identity_custody = 'root-key-file-root-signer/v1'));

-- The custody an endpoint enrolled with. An endpoint with none recorded, which is
-- every endpoint that enrolled before this, has a NULL custody and the class
-- unknown. Nothing is inferred for it. IS TRUE refuses a NULL custody that claims
-- a known class.
ALTER TABLE managed_endpoints
    ADD COLUMN device_identity_custody text,
    ADD COLUMN device_identity_custody_class text NOT NULL DEFAULT 'unknown',
    ADD CONSTRAINT managed_endpoints_device_identity_custody_check CHECK ((
        (device_identity_custody IS NULL AND device_identity_custody_class = 'unknown')
        OR (device_identity_custody_class = 'software-unattested' AND (
            (platform = 'macos' AND device_identity_custody = 'system-keychain-root-helper/v1')
            OR (platform = 'linux' AND device_identity_custody = 'root-key-file-root-signer/v1')))
    ) IS TRUE);

-- Linux has one supported prefix. It was any prefix but the Mac one.
ALTER TABLE managed_endpoints
    DROP CONSTRAINT managed_endpoints_platform_prefix_binding_check,
    ADD CONSTRAINT managed_endpoints_platform_prefix_binding_check CHECK (
        (platform = 'macos' AND homebrew_prefix = '/opt/homebrew')
        OR (platform = 'linux' AND homebrew_prefix = '/home/linuxbrew/.linuxbrew'));
ALTER TABLE device_authentication_challenges
    DROP CONSTRAINT device_authentication_challenges_platform_prefix_binding_check,
    ADD CONSTRAINT device_authentication_challenges_platform_prefix_binding_check CHECK (
        platform IS NULL OR (platform = 'macos' AND homebrew_prefix = '/opt/homebrew')
        OR (platform = 'linux' AND homebrew_prefix = '/home/linuxbrew/.linuxbrew'));
