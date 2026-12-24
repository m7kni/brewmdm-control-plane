-- brewmdm-migration: 040
-- from-digest: ade1f48b77c8e040cad01c6caa344627e6852bf822ea9965aae30dcc9256be84
-- to-digest: 8b956323587b9e32d3377cec7b70fc6ff1558470e383ed0c44a723487647b3eb

-- ADE observations are server-scoped provider data, NOT MDM enrollment identity.
-- Serial numbers here confer no device authority and are never joined to SCEP.
CREATE TABLE mdm_ade_sync_state (
    server_id varchar(255) PRIMARY KEY,
    credential_version varchar(255) NOT NULL,
    cursor_value text,
    cursor_observed_at timestamptz,
    CHECK (length(server_id) > 0 AND length(credential_version) > 0),
    CHECK ((cursor_value IS NULL) = (cursor_observed_at IS NULL)),
    CHECK (cursor_value IS NULL OR octet_length(cursor_value) BETWEEN 1 AND 4096)
);

CREATE TABLE mdm_ade_device_operations (
    server_id varchar(255) NOT NULL REFERENCES mdm_ade_sync_state(server_id),
    serial_number varchar(127) NOT NULL CHECK (length(serial_number) > 0),
    op_type text NOT NULL CHECK (op_type IN ('added','modified','deleted')),
    -- Text retains the normalized RFC3339Nano identity: timestamptz truncates
    -- nanoseconds, collapsing two distinct provider operations into one.
    op_date text NOT NULL,
    document jsonb NOT NULL CHECK (jsonb_typeof(document) = 'object'),
    PRIMARY KEY (server_id, serial_number, op_type, op_date)
);

CREATE TABLE mdm_ade_devices (
    server_id varchar(255) NOT NULL REFERENCES mdm_ade_sync_state(server_id),
    serial_number varchar(127) NOT NULL CHECK (length(serial_number) > 0),
    document jsonb NOT NULL CHECK (jsonb_typeof(document) = 'object'),
    effective_second bigint NOT NULL,
    effective_nanosecond integer NOT NULL CHECK (effective_nanosecond BETWEEN 0 AND 999999999),
    deleted boolean NOT NULL,
    PRIMARY KEY (server_id, serial_number)
);

CREATE TABLE mdm_ade_profiles (
    server_id varchar(255) NOT NULL REFERENCES mdm_ade_sync_state(server_id),
    profile_uuid varchar(255) NOT NULL CHECK (length(profile_uuid) > 0),
    platform text NOT NULL CHECK (platform IN ('macos','ios','ipados')),
    os_major integer NOT NULL CHECK (os_major BETWEEN 1 AND 27),
    os_minor integer NOT NULL CHECK (os_minor BETWEEN 0 AND 99),
    definition jsonb NOT NULL CHECK (jsonb_typeof(definition) = 'object'),
    PRIMARY KEY (server_id, profile_uuid)
);

CREATE TABLE mdm_ade_profile_assignments (
    server_id varchar(255) NOT NULL,
    profile_uuid varchar(255) NOT NULL,
    serial_number varchar(127) NOT NULL,
    state text NOT NULL CHECK (state IN ('SUCCESS','THROTTLED','NOT_ACCESSIBLE','FAILED','upstream-rejected')),
    attempt integer NOT NULL CHECK (attempt BETWEEN 1 AND 3),
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (server_id, profile_uuid, serial_number),
    FOREIGN KEY (server_id, profile_uuid) REFERENCES mdm_ade_profiles(server_id, profile_uuid)
    -- No device FK: a later full refetch may remove the device; its assignment
    -- result remains useful evidence and is not enrollment authority.
);

REVOKE ALL ON mdm_ade_sync_state, mdm_ade_device_operations, mdm_ade_devices,
    mdm_ade_profiles, mdm_ade_profile_assignments FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON mdm_ade_sync_state, mdm_ade_device_operations,
    mdm_ade_devices, mdm_ade_profiles, mdm_ade_profile_assignments TO brewmdm_app;
GRANT DELETE ON mdm_ade_devices TO brewmdm_app;
