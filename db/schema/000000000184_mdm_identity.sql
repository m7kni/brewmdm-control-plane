-- Challenges retain only a digest. Consumption is one conditional UPDATE.
CREATE TABLE mdm_scep_challenges (
    digest bytea PRIMARY KEY CHECK (octet_length(digest) = 32),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz
);
CREATE TABLE mdm_scep_identities (
    certificate_sha256 bytea PRIMARY KEY CHECK (octet_length(certificate_sha256) = 32),
    certificate_der bytea NOT NULL,
    expires_at timestamptz NOT NULL,
    issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    device_channel_id varchar(255),
    revoked_at timestamptz
);
REVOKE ALL ON mdm_scep_challenges, mdm_scep_identities FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_scep_challenges, mdm_scep_identities TO brewmdm_app;
GRANT UPDATE (consumed_at) ON mdm_scep_challenges TO brewmdm_app;
GRANT UPDATE (device_channel_id, revoked_at) ON mdm_scep_identities TO brewmdm_app;

-- Authenticate clears stale bootstrap escrow before binding a new identity.
GRANT DELETE ON mdm_device_escrow TO brewmdm_app;
