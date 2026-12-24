-- brewmdm-migration: 221
-- from-digest: bec692159463356d09bc04b6f5fcc378250e67c1ed16e83dd19adde2567e7a98
-- to-digest: 609a0decc6f2f5373f90653f0c4577b4bd871ad5e289221cb8f8207a6a5ef783

-- Keep only the public profile shape and challenge digests. The renewal
-- challenge itself exists only in the authenticated InstallProfile response.
CREATE TABLE mdm_identity_renewal_profiles (
    lineage_sha256 bytea PRIMARY KEY REFERENCES mdm_issued_profile_rights(challenge_sha256),
    template bytea NOT NULL CHECK (octet_length(template) > 0)
);

CREATE TABLE mdm_identity_renewal_attempts (
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id),
    command_id uuid PRIMARY KEY REFERENCES mdm_commands(id),
    predecessor_sha256 bytea NOT NULL REFERENCES mdm_scep_identities(certificate_sha256),
    challenge_sha256 bytea UNIQUE REFERENCES mdm_scep_challenges(digest),
    successor_sha256 bytea UNIQUE REFERENCES mdm_scep_identities(certificate_sha256),
    created_at timestamptz NOT NULL,
    CHECK (successor_sha256 IS NULL OR (challenge_sha256 IS NOT NULL AND successor_sha256 <> predecessor_sha256))
);
CREATE INDEX mdm_identity_renewal_attempts_predecessor_idx
    ON mdm_identity_renewal_attempts (enrolment_id, predecessor_sha256, created_at DESC);

REVOKE ALL ON mdm_identity_renewal_profiles, mdm_identity_renewal_attempts FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_identity_renewal_profiles, mdm_identity_renewal_attempts TO brewmdm_app;
GRANT UPDATE (challenge_sha256, successor_sha256) ON mdm_identity_renewal_attempts TO brewmdm_app;
