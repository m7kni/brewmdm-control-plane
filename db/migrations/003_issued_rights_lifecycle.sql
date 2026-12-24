-- brewmdm-migration: 003
-- from-digest: 6caa7d08ca747796a78665c35ddd4371659983792167cd31b34697cee963fea7
-- to-digest: 40cf52ca9a74dab643cbee49007f83daff6b8fe32e13bc014933d2fc9383cbf1
ALTER TABLE mdm_issued_profile_rights
    ADD CONSTRAINT mdm_issued_profile_rights_challenge_mask_key
    UNIQUE (challenge_sha256, rights_mask);

ALTER TABLE mdm_issued_profile_identities
    ADD CONSTRAINT mdm_issued_profile_identities_certificate_challenge_key
    UNIQUE (certificate_sha256, challenge_sha256);

-- Authenticate moves every device and user channel rights row into immutable
-- history before replacing the certificate association. The enrolment UUID is
-- deliberately not a foreign key so later device retirement cannot erase the
-- issuance record.
CREATE TABLE mdm_issued_access_rights_archive (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    enrolment_id uuid NOT NULL,
    certificate_sha256 bytea NOT NULL,
    challenge_sha256 bytea NOT NULL,
    rights_mask bigint NOT NULL CHECK (rights_mask >= 0),
    issued_at timestamptz NOT NULL,
    archived_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (octet_length(certificate_sha256) = 32),
    CHECK (octet_length(challenge_sha256) = 32),
    FOREIGN KEY (certificate_sha256, challenge_sha256)
        REFERENCES mdm_issued_profile_identities (certificate_sha256, challenge_sha256),
    FOREIGN KEY (challenge_sha256, rights_mask)
        REFERENCES mdm_issued_profile_rights (challenge_sha256, rights_mask)
);

CREATE INDEX mdm_issued_access_rights_archive_enrolment_idx
    ON mdm_issued_access_rights_archive (enrolment_id, archived_at DESC);
CREATE INDEX mdm_issued_access_rights_archive_challenge_idx
    ON mdm_issued_access_rights_archive (challenge_sha256, archived_at DESC);

REVOKE ALL ON mdm_issued_access_rights_archive FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_issued_access_rights_archive TO brewmdm_app;
GRANT DELETE ON mdm_issued_access_rights TO brewmdm_app;
