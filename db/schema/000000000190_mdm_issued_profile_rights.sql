-- The challenge digest is the immutable identity of one generated enrolment
-- profile. Its exact access-rights mask is reserved with the challenge before
-- the profile can leave the server.
CREATE TABLE mdm_issued_profile_rights (
    challenge_sha256 bytea PRIMARY KEY REFERENCES mdm_scep_challenges(digest),
    rights_mask bigint NOT NULL CHECK (rights_mask BETWEEN 1 AND 8191),
    issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (octet_length(challenge_sha256) = 32)
);

-- Initial SCEP issuance and each authorised renewal append a certificate link
-- to the same profile issuance. The one-to-many shape preserves provenance
-- across certificate renewal without copying or guessing a rights mask.
CREATE TABLE mdm_issued_profile_identities (
    certificate_sha256 bytea PRIMARY KEY REFERENCES mdm_scep_identities(certificate_sha256),
    challenge_sha256 bytea NOT NULL REFERENCES mdm_issued_profile_rights(challenge_sha256),
    linked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (octet_length(certificate_sha256) = 32),
    CHECK (octet_length(challenge_sha256) = 32)
);

CREATE INDEX mdm_issued_profile_identities_challenge_idx
    ON mdm_issued_profile_identities (challenge_sha256);

REVOKE ALL ON mdm_issued_profile_rights, mdm_issued_profile_identities FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_issued_profile_rights, mdm_issued_profile_identities TO brewmdm_app;
