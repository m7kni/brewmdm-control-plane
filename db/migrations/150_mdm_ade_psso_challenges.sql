-- brewmdm-migration: 150
-- from-digest: 5498579dd3a0cd077c51ffd8b2e856c8d3547ec833477efe0b5b91a9a1412750
-- to-digest: 5752476099456c5b0cfea20321f6507cead49b4d97d3c1b2ef6493c859ca9b18

-- Setup Assistant Platform SSO challenges (#365, BMC-0234 AC3).
--
-- One row per ADE device (server and serial): the latest com.apple.psso.required
-- challenge the enrolment route issued to it. The row binds the challenge to the
-- serial and UDID of the device's signed MachineInfo, to the ADE profile its
-- current synced assignment named, and to the digest of the policy whose
-- profile, package and authentication references the device was sent. A new
-- challenge for the same device replaces the row, so at most one is live.
--
-- The authentication start reference (in AuthURL) and the continuation (the
-- Bearer access token Apple's callback URL carries) are stored only as SHA-256
-- digests. A challenge moves issued -> started (its AuthURL was opened, once)
-- -> authenticated (the person was authenticated and one continuation was
-- minted) -> redeemed (that continuation admitted one enrolment). Each step is
-- taken once and only before expires_at, so neither reference can be replayed.
CREATE TABLE mdm_ade_psso_challenges (
    server_id varchar(255) NOT NULL,
    serial_number varchar(255) NOT NULL CHECK (serial_number ~ '^[!-~]{1,255}$'),
    udid varchar(255) NOT NULL CHECK (udid ~ '^[!-~]{1,255}$'),
    profile_uuid varchar(255) NOT NULL,
    policy_sha256 bytea NOT NULL CHECK (octet_length(policy_sha256) = 32),
    attempt_id uuid NOT NULL UNIQUE CHECK (attempt_id <> '00000000-0000-0000-0000-000000000000'),
    start_sha256 bytea NOT NULL UNIQUE CHECK (octet_length(start_sha256) = 32),
    continuation_sha256 bytea UNIQUE CHECK (continuation_sha256 IS NULL OR octet_length(continuation_sha256) = 32),
    state text NOT NULL CHECK (state IN ('issued', 'started', 'authenticated', 'redeemed')),
    issued_at timestamptz NOT NULL CHECK (isfinite(issued_at)),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at) AND expires_at > issued_at),
    started_at timestamptz CHECK (started_at IS NULL OR isfinite(started_at)),
    authenticated_at timestamptz CHECK (authenticated_at IS NULL OR isfinite(authenticated_at)),
    redeemed_at timestamptz CHECK (redeemed_at IS NULL OR isfinite(redeemed_at)),
    PRIMARY KEY (server_id, serial_number),
    FOREIGN KEY (server_id, profile_uuid) REFERENCES mdm_ade_profiles(server_id, profile_uuid) ON DELETE CASCADE,
    CHECK ((state = 'issued') = (started_at IS NULL)),
    CHECK ((state IN ('issued', 'started')) = (authenticated_at IS NULL)),
    CHECK ((state IN ('issued', 'started')) = (continuation_sha256 IS NULL)),
    CHECK ((state = 'redeemed') = (redeemed_at IS NOT NULL))
);
CREATE INDEX mdm_ade_psso_challenges_profile_idx ON mdm_ade_psso_challenges (server_id, profile_uuid);

REVOKE ALL ON mdm_ade_psso_challenges FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_ade_psso_challenges TO brewmdm_app;
GRANT UPDATE (udid, profile_uuid, policy_sha256, attempt_id, start_sha256, continuation_sha256, state, issued_at, expires_at, started_at, authenticated_at, redeemed_at) ON mdm_ade_psso_challenges TO brewmdm_app;
