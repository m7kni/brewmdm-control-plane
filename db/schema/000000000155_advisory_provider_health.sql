-- Provider health is a secret-free operational projection. A disabled
-- provider is deliberately distinct from a failed or stale provider.
CREATE TABLE advisory_provider_health (
    provider text PRIMARY KEY CHECK (provider IN ('osv', 'nvd', 'epss', 'kev')),
    enabled boolean NOT NULL,
    state text NOT NULL CHECK (state IN ('available', 'unavailable', 'disabled')),
    last_attempt_at timestamptz,
    last_success_at timestamptz,
    advisories_seen bigint NOT NULL DEFAULT 0 CHECK (advisories_seen >= 0),
    consecutive_failures bigint NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
    CHECK ((enabled AND state <> 'disabled') OR (NOT enabled AND state = 'disabled'))
);

CREATE TABLE advisory_notification_events (
    id uuid PRIMARY KEY,
    refresh_id uuid NOT NULL REFERENCES advisory_refreshes (id) ON DELETE CASCADE,
    event_type text NOT NULL CHECK (event_type IN (
        'advisory.provider-failed',
        'advisory.provider-stale',
        'vulnerability.critical-found'
    )),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (refresh_id, event_type)
);

INSERT INTO advisory_provider_health (provider, enabled, state) VALUES
    ('osv', false, 'disabled'),
    ('nvd', false, 'disabled'),
    ('epss', false, 'disabled'),
    ('kev', false, 'disabled');

REVOKE ALL ON advisory_provider_health, advisory_notification_events FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON advisory_provider_health TO brewmdm_app;
GRANT SELECT, INSERT ON advisory_notification_events TO brewmdm_app;
