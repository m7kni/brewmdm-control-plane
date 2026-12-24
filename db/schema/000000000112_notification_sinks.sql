-- Webhook signing material is sealed through the existing endpoint-secret
-- custody interface; no notification read projection includes these columns.
ALTER TABLE outbox_events DROP CONSTRAINT IF EXISTS outbox_events_topic_check;
ALTER TABLE outbox_events DROP CONSTRAINT IF EXISTS outbox_events_topic_check1;
ALTER TABLE outbox_events ADD CONSTRAINT outbox_events_topic_check
    CHECK (topic IN ('audit.event-recorded', 'report.digest-ready', 'notification.delivery-requested'));
ALTER TABLE outbox_events DROP CONSTRAINT IF EXISTS outbox_events_payload_check;
ALTER TABLE outbox_events DROP CONSTRAINT IF EXISTS outbox_events_payload_check1;
ALTER TABLE outbox_events DROP CONSTRAINT IF EXISTS outbox_events_check;
ALTER TABLE outbox_events ADD CONSTRAINT outbox_events_payload_check CHECK (
    jsonb_typeof(payload) = 'object'
    AND CASE topic
        WHEN 'audit.event-recorded' THEN payload ? 'auditEventId' AND jsonb_typeof(payload->'auditEventId') = 'string' AND payload - 'auditEventId' = '{}'::jsonb AND ((payload->>'auditEventId')::uuid)::text = payload->>'auditEventId' AND (payload->>'auditEventId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
        WHEN 'report.digest-ready' THEN payload ? 'reportDigestId' AND jsonb_typeof(payload->'reportDigestId') = 'string' AND payload - 'reportDigestId' = '{}'::jsonb AND ((payload->>'reportDigestId')::uuid)::text = payload->>'reportDigestId' AND (payload->>'reportDigestId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
        WHEN 'notification.delivery-requested' THEN payload ?& ARRAY['subscriptionId','eventRecordId'] AND payload - ARRAY['subscriptionId','eventRecordId'] = '{}'::jsonb AND jsonb_typeof(payload->'subscriptionId') = 'string' AND jsonb_typeof(payload->'eventRecordId') = 'string' AND ((payload->>'subscriptionId')::uuid)::text = payload->>'subscriptionId' AND ((payload->>'eventRecordId')::uuid)::text = payload->>'eventRecordId'
        ELSE false
    END
);

CREATE TABLE notification_allowed_hosts (
    host text PRIMARY KEY CHECK (host = lower(host) AND host <> ''),
    created_by_user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL
);

CREATE TABLE notification_sinks (
    id uuid PRIMARY KEY,
    kind text NOT NULL CHECK (kind IN ('email', 'slack', 'webhook')),
    host text REFERENCES notification_allowed_hosts (host),
    endpoint_url_revision_id uuid UNIQUE,
    endpoint_url_dek_generation integer CHECK (endpoint_url_dek_generation = 1),
    endpoint_url_aad_version smallint CHECK (endpoint_url_aad_version = 1),
    endpoint_url_nonce bytea CHECK (endpoint_url_nonce IS NULL OR octet_length(endpoint_url_nonce) = 12),
    endpoint_url_ciphertext bytea CHECK (endpoint_url_ciphertext IS NULL OR octet_length(endpoint_url_ciphertext) > 0),
    endpoint_url_tag bytea CHECK (endpoint_url_tag IS NULL OR octet_length(endpoint_url_tag) = 16),
    signing_key_revision_id uuid UNIQUE,
    signing_key_dek_generation integer CHECK (signing_key_dek_generation = 1),
    signing_key_aad_version smallint CHECK (signing_key_aad_version = 1),
    signing_key_nonce bytea CHECK (signing_key_nonce IS NULL OR octet_length(signing_key_nonce) = 12),
    signing_key_ciphertext bytea CHECK (signing_key_ciphertext IS NULL OR octet_length(signing_key_ciphertext) > 0),
    signing_key_tag bytea CHECK (signing_key_tag IS NULL OR octet_length(signing_key_tag) = 16),
    created_by_user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL,
    CHECK ((kind = 'email' AND host IS NULL AND endpoint_url_revision_id IS NULL AND endpoint_url_dek_generation IS NULL AND endpoint_url_aad_version IS NULL AND endpoint_url_nonce IS NULL AND endpoint_url_ciphertext IS NULL AND endpoint_url_tag IS NULL) OR (kind IN ('slack', 'webhook') AND host IS NOT NULL AND endpoint_url_revision_id IS NOT NULL AND endpoint_url_dek_generation IS NOT NULL AND endpoint_url_aad_version IS NOT NULL AND endpoint_url_nonce IS NOT NULL AND endpoint_url_ciphertext IS NOT NULL AND endpoint_url_tag IS NOT NULL)),
    CHECK ((kind = 'webhook' AND signing_key_revision_id IS NOT NULL AND signing_key_dek_generation IS NOT NULL AND signing_key_aad_version IS NOT NULL AND signing_key_nonce IS NOT NULL AND signing_key_ciphertext IS NOT NULL AND signing_key_tag IS NOT NULL) OR (kind <> 'webhook' AND signing_key_revision_id IS NULL AND signing_key_dek_generation IS NULL AND signing_key_aad_version IS NULL AND signing_key_nonce IS NULL AND signing_key_ciphertext IS NULL AND signing_key_tag IS NULL))
);

CREATE TABLE notification_subscriptions (
    id uuid PRIMARY KEY,
    sink_id uuid NOT NULL REFERENCES notification_sinks (id) ON DELETE CASCADE,
    event_type text NOT NULL REFERENCES notification_event_catalogue (event_type),
    filter jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(filter) = 'object'),
    created_by_user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL,
    UNIQUE (sink_id, event_type)
);

CREATE TABLE notification_deliveries (
    id uuid PRIMARY KEY,
    subscription_id uuid NOT NULL REFERENCES notification_subscriptions (id),
    event_record_id uuid NOT NULL,
    outbox_event_id uuid UNIQUE,
    created_at timestamptz NOT NULL,
    delivered_at timestamptz,
    failed_at timestamptz,
    UNIQUE (subscription_id, event_record_id),
    CHECK ((delivered_at IS NULL) OR (failed_at IS NULL))
);

CREATE TABLE notification_audit_events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    action text NOT NULL CHECK (action IN ('sink-created', 'subscription-created', 'subscription-deleted')),
    actor_user_id uuid NOT NULL REFERENCES users (id),
    subscription_id uuid REFERENCES notification_subscriptions (id),
    occurred_at timestamptz NOT NULL,
    CHECK ((action = 'sink-created' AND subscription_id IS NULL) OR (action IN ('subscription-created', 'subscription-deleted') AND subscription_id IS NOT NULL))
);

REVOKE ALL ON notification_allowed_hosts, notification_sinks, notification_subscriptions, notification_deliveries, notification_audit_events FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON notification_allowed_hosts, notification_sinks, notification_subscriptions TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE ON notification_deliveries TO brewmdm_app;
GRANT SELECT, INSERT ON notification_audit_events TO brewmdm_app;
