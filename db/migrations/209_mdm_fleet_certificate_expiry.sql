-- brewmdm-migration: 209
-- from-digest: 469bfb8741f71924f922ca0cf7b0bb685ff8d1e44de04675a09f4de57873f012
-- to-digest: 980f832852d85aa1b3e7c73437bc3e73705f03b7fb72e246c7a18d07ce465436

-- One alert for each enrolment and certificate, not one for each receipt or state.
-- Claims outlive inventory refresh so it cannot re-arm an alert. No backfill.
CREATE TABLE mdm_device_certificate_expiry_alarms (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    enrolment_id uuid NOT NULL,
    fingerprint text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
    transition text NOT NULL CHECK (transition IN ('expiring', 'expired')),
    recorded_at timestamptz NOT NULL CHECK (isfinite(recorded_at)),
    UNIQUE (enrolment_id, fingerprint)
);

REVOKE ALL ON mdm_device_certificate_expiry_alarms FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_device_certificate_expiry_alarms TO brewmdm_app;

INSERT INTO notification_event_catalogue(event_type, display_name)
VALUES ('mdm.device-certificate.expiry', 'Device certificate expiring or expired');
