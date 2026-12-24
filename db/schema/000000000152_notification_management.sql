-- Notification configuration audit rows retain opaque target identifiers after
-- configuration deletion. Destination values never enter the audit record.
INSERT INTO notification_event_catalogue (event_type, display_name) VALUES
    ('advisory.provider-failed', 'Advisory provider failed'),
    ('advisory.provider-stale', 'Advisory provider data stale');

GRANT DELETE ON outbox_events TO brewmdm_app;

ALTER TABLE notification_deliveries
    DROP CONSTRAINT notification_deliveries_subscription_id_fkey,
    ADD CONSTRAINT notification_deliveries_subscription_id_fkey
        FOREIGN KEY (subscription_id) REFERENCES notification_subscriptions (id) ON DELETE CASCADE;

ALTER TABLE notification_audit_events
    DROP CONSTRAINT notification_audit_events_subscription_id_fkey,
    DROP CONSTRAINT notification_audit_events_action_check,
    DROP CONSTRAINT notification_audit_events_check,
    ADD COLUMN sink_id uuid;

ALTER TABLE notification_audit_events
    ADD CONSTRAINT notification_audit_events_action_check CHECK (
        action IN (
            'sink-created',
            'sink-updated',
            'sink-deleted',
            'sink-test-fired',
            'subscription-created',
            'subscription-deleted'
        )
    ),
    ADD CONSTRAINT notification_audit_events_target_check CHECK (
        (action IN ('sink-created', 'sink-updated', 'sink-deleted', 'sink-test-fired') AND sink_id IS NOT NULL AND subscription_id IS NULL)
        OR (action IN ('subscription-created', 'subscription-deleted') AND subscription_id IS NOT NULL AND sink_id IS NULL)
    ) NOT VALID;
