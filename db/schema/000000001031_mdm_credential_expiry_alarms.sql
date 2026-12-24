-- One durable claim per instance-credential expiry alarm: the credential
-- kind, its exact expiry instant and the 60/30/14/7-day or expired schedule
-- window. A renewed credential has a new expiry instant and alarms afresh;
-- a repeated maintenance tick inside one window claims nothing. Rows carry no
-- credential material, account hint, server identity or custody coordinate.
CREATE TABLE mdm_credential_expiry_alarms (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    credential_kind text NOT NULL CHECK (credential_kind IN ('push-certificate', 'ade-token')),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
    alarm_window text NOT NULL CHECK (alarm_window IN ('60d', '30d', '14d', '7d', 'expired')),
    recorded_at timestamptz NOT NULL CHECK (isfinite(recorded_at)),
    UNIQUE (credential_kind, expires_at, alarm_window)
);
REVOKE ALL ON mdm_credential_expiry_alarms FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_credential_expiry_alarms TO brewmdm_app;
