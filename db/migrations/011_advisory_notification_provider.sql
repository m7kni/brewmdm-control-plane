-- brewmdm-migration: 011
-- from-digest: 194d58ab6414d04644c7045bdff76aba80a0101721c93eaa1ab5203944621bb3
-- to-digest: 5a2f7e334073b4fcaf27fab02cd450808809326cda799c4fda71a08249fa1cce
-- Preserve provider attribution for advisory health notifications. Critical
-- findings remain aggregate events and therefore retain a nullable provider.
ALTER TABLE advisory_notification_events
    ADD COLUMN provider text REFERENCES advisory_provider_health (provider);

ALTER TABLE advisory_notification_events
    DROP CONSTRAINT advisory_notification_events_refresh_id_event_type_key;

ALTER TABLE advisory_notification_events
    -- Keep pre-attribution failed/stale rows readable; new and updated rows
    -- are still checked against the provider-attribution contract.
    ADD CONSTRAINT advisory_notification_events_provider_check CHECK (
        (event_type = 'vulnerability.critical-found' AND provider IS NULL)
        OR (event_type IN ('advisory.provider-failed', 'advisory.provider-stale') AND provider IS NOT NULL)
    ) NOT VALID;

ALTER TABLE advisory_notification_events
    ADD CONSTRAINT advisory_notification_events_refresh_event_provider_key
        UNIQUE (refresh_id, event_type, provider);

CREATE UNIQUE INDEX advisory_notification_events_critical_once_idx
    ON advisory_notification_events (refresh_id, event_type)
    WHERE event_type = 'vulnerability.critical-found';
