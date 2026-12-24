ALTER TABLE managed_endpoints
    ADD COLUMN first_authoritative_activity_at timestamptz;

UPDATE managed_endpoints
SET first_authoritative_activity_at = last_seen_at
WHERE last_seen_at > created_at;

ALTER TABLE managed_endpoints
    ADD CONSTRAINT managed_endpoints_first_authoritative_activity_consistent CHECK (
        first_authoritative_activity_at IS NULL
        OR first_authoritative_activity_at <= last_seen_at
    );

CREATE INDEX managed_endpoints_active_never_seen_idx
    ON managed_endpoints (created_at, id)
    WHERE status = 'active' AND first_authoritative_activity_at IS NULL;

GRANT UPDATE (first_authoritative_activity_at) ON managed_endpoints TO brewmdm_app;
