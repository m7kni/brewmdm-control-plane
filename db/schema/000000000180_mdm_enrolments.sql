-- MDM channels are deliberately distinct from BrewMDM agent endpoints. A
-- correlation is explicit, reviewable, and never changes endpoint ownership.
CREATE TABLE mdm_devices (
    device_channel_id varchar(255) PRIMARY KEY CHECK (length(device_channel_id) > 0),
    serial_number varchar(127),
    hardware_udid varchar(255),
    provisioning_udid varchar(255),
    model_identifier varchar(255),
    operating_system varchar(64),
    os_version varchar(128),
    apple_silicon boolean,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE mdm_users (
    user_channel_id varchar(255) PRIMARY KEY CHECK (length(user_channel_id) > 0),
    device_channel_id varchar(255) NOT NULL REFERENCES mdm_devices(device_channel_id) ON DELETE CASCADE ON UPDATE CASCADE,
    short_name varchar(255),
    long_name varchar(255),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (user_channel_id, device_channel_id)
);

-- The UUID is the only downstream key. normalised_id follows the upstream
-- channel resolution: device channel ID, or device channel ID:user channel ID.
CREATE TABLE mdm_enrolments (
    id uuid PRIMARY KEY,
    normalised_id varchar(511) NOT NULL UNIQUE CHECK (length(normalised_id) > 0),
    device_channel_id varchar(255) NOT NULL REFERENCES mdm_devices(device_channel_id) ON DELETE CASCADE ON UPDATE CASCADE,
    user_channel_id varchar(255),
    enrolment_type text NOT NULL CHECK (enrolment_type IN ('device', 'user', 'shared-ipad', 'user-enrollment-device', 'user-enrollment')),
    topic varchar(255),
    push_magic varchar(127),
    token_hex varchar(255),
    enabled boolean NOT NULL DEFAULT false,
    checked_out boolean NOT NULL DEFAULT false,
    token_update_tally integer NOT NULL DEFAULT 0 CHECK (token_update_tally >= 0),
    last_seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    access_rights jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(access_rights) = 'array'),
    server_capabilities jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(server_capabilities) = 'array'),
    supervised boolean,
    ddm_declarations_token text,
    ddm_client_capabilities jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(ddm_client_capabilities) = 'object'),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (user_channel_id, device_channel_id)
        REFERENCES mdm_users(user_channel_id, device_channel_id) ON DELETE CASCADE ON UPDATE CASCADE,
    CHECK (
        (enrolment_type IN ('device', 'user-enrollment-device') AND user_channel_id IS NULL AND normalised_id = device_channel_id)
        OR
        (enrolment_type IN ('user', 'shared-ipad', 'user-enrollment') AND user_channel_id IS NOT NULL AND normalised_id = device_channel_id || ':' || user_channel_id)
    ),
    CHECK ((topic IS NULL) = (push_magic IS NULL) AND (topic IS NULL) = (token_hex IS NULL)),
    CHECK ((enabled AND token_update_tally > 0 AND topic IS NOT NULL) OR (NOT enabled AND token_update_tally = 0 AND topic IS NULL))
);

CREATE INDEX mdm_enrolments_device_channel_idx ON mdm_enrolments (device_channel_id);
CREATE INDEX mdm_enrolments_enabled_idx ON mdm_enrolments (enabled) WHERE enabled;

-- Certificates authenticate a physical device channel. Authenticate replaces
-- this set before any later token update may re-enable a channel.
CREATE TABLE mdm_certificate_auth_associations (
    device_channel_id varchar(255) NOT NULL REFERENCES mdm_devices(device_channel_id) ON DELETE CASCADE ON UPDATE CASCADE,
    certificate_sha256 bytea NOT NULL CHECK (octet_length(certificate_sha256) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (device_channel_id, certificate_sha256)
);

-- This is a correlation record, not a join key. The automatic high rule is
-- stricter than serial matching: normalized serial, model, operating system,
-- and OS version must all match uniquely, with no prior conflict. It never
-- writes managed_endpoints or any ownership projection.
CREATE TABLE mdm_agent_device_correlations (
    id uuid PRIMARY KEY,
    device_channel_id varchar(255) NOT NULL UNIQUE REFERENCES mdm_devices(device_channel_id) ON DELETE CASCADE ON UPDATE CASCADE,
    agent_device_id uuid REFERENCES managed_endpoints(id),
    status text NOT NULL CHECK (status IN ('verified', 'high', 'uncorrelated', 'conflict')),
    confidence text NOT NULL CHECK (confidence IN ('verified', 'high', 'none')),
    evidence jsonb NOT NULL CHECK (jsonb_typeof(evidence) = 'object'),
    evidence_digest bytea NOT NULL CHECK (octet_length(evidence_digest) = 32),
    evaluated_at timestamptz NOT NULL,
    CHECK ((status IN ('verified', 'high')) = (agent_device_id IS NOT NULL)),
    CHECK ((status = 'verified' AND confidence = 'verified') OR
           (status = 'high' AND confidence = 'high') OR
           (status IN ('uncorrelated', 'conflict') AND confidence = 'none'))
);

CREATE INDEX mdm_agent_device_correlations_agent_device_idx
    ON mdm_agent_device_correlations (agent_device_id, evaluated_at DESC);

REVOKE ALL ON mdm_devices, mdm_users, mdm_enrolments, mdm_certificate_auth_associations,
    mdm_agent_device_correlations FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_devices, mdm_users, mdm_enrolments, mdm_certificate_auth_associations,
    mdm_agent_device_correlations TO brewmdm_app;
GRANT UPDATE (serial_number, hardware_udid, provisioning_udid, model_identifier, operating_system,
    os_version, apple_silicon, updated_at) ON mdm_devices TO brewmdm_app;
GRANT UPDATE (device_channel_id, short_name, long_name, updated_at) ON mdm_users TO brewmdm_app;
GRANT UPDATE (device_channel_id, user_channel_id, enrolment_type, topic, push_magic, token_hex,
    enabled, checked_out, token_update_tally, last_seen_at, access_rights, server_capabilities, supervised,
    ddm_declarations_token, ddm_client_capabilities, updated_at) ON mdm_enrolments TO brewmdm_app;
GRANT UPDATE (agent_device_id, status, confidence, evidence, evidence_digest, evaluated_at)
    ON mdm_agent_device_correlations TO brewmdm_app;
GRANT DELETE ON mdm_certificate_auth_associations TO brewmdm_app;
