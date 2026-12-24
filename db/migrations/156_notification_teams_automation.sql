-- brewmdm-migration: 156
-- from-digest: 9bb2f196bcbb032371166f56f7ac67433b4705f2d771ece6bf4babeee3e314ee
-- to-digest: 8532a6d7febf7346095d37fd45049571626fe67a5e7b0b0b21f06b640e77cf5d

-- Notification destinations and automation payloads (#1578, #1604).
--
-- A Microsoft Teams sink is a sealed workflow webhook URL, so it takes the
-- slack and webhook column shape. A sink counts its consecutive failed
-- deliveries (events that exhausted their retries) and is paused only after
-- sustained failure: both the count and the minimum span since the first
-- failure of the run, bounds in the notification limits manifest. An owner
-- resumes it. An event skipped while a sink is paused leaves a drop receipt.
-- Every published event leaves one event record so a receiver can read what
-- the event is about.
ALTER TABLE notification_sinks DROP CONSTRAINT notification_sinks_kind_check;
ALTER TABLE notification_sinks ADD CONSTRAINT notification_sinks_kind_check CHECK (kind IN ('email', 'slack', 'webhook', 'teams'));

ALTER TABLE notification_sinks DROP CONSTRAINT notification_sinks_destination_check;
ALTER TABLE notification_sinks ADD CONSTRAINT notification_sinks_destination_check CHECK (
    (kind = 'email' AND destination_source = 'sealed' AND host IS NULL AND endpoint_url_revision_id IS NULL AND endpoint_url_dek_generation IS NULL AND endpoint_url_aad_version IS NULL AND endpoint_url_nonce IS NULL AND endpoint_url_ciphertext IS NULL AND endpoint_url_tag IS NULL AND email_recipient_revision_id IS NOT NULL AND email_recipient_dek_generation IS NOT NULL AND email_recipient_aad_version IS NOT NULL AND email_recipient_nonce IS NOT NULL AND email_recipient_ciphertext IS NOT NULL AND email_recipient_tag IS NOT NULL)
    OR (kind = 'email' AND destination_source = 'process-configuration' AND host IS NULL AND endpoint_url_revision_id IS NULL AND endpoint_url_dek_generation IS NULL AND endpoint_url_aad_version IS NULL AND endpoint_url_nonce IS NULL AND endpoint_url_ciphertext IS NULL AND endpoint_url_tag IS NULL AND email_recipient_revision_id IS NULL AND email_recipient_dek_generation IS NULL AND email_recipient_aad_version IS NULL AND email_recipient_nonce IS NULL AND email_recipient_ciphertext IS NULL AND email_recipient_tag IS NULL)
    OR (kind IN ('slack', 'webhook', 'teams') AND destination_source = 'sealed' AND host IS NOT NULL AND endpoint_url_revision_id IS NOT NULL AND endpoint_url_dek_generation IS NOT NULL AND endpoint_url_aad_version IS NOT NULL AND endpoint_url_nonce IS NOT NULL AND endpoint_url_ciphertext IS NOT NULL AND endpoint_url_tag IS NOT NULL AND email_recipient_revision_id IS NULL AND email_recipient_dek_generation IS NULL AND email_recipient_aad_version IS NULL AND email_recipient_nonce IS NULL AND email_recipient_ciphertext IS NULL AND email_recipient_tag IS NULL)
    OR (kind = 'slack' AND destination_source = 'process-configuration' AND host IS NOT NULL AND endpoint_url_revision_id IS NULL AND endpoint_url_dek_generation IS NULL AND endpoint_url_aad_version IS NULL AND endpoint_url_nonce IS NULL AND endpoint_url_ciphertext IS NULL AND endpoint_url_tag IS NULL AND email_recipient_revision_id IS NULL AND email_recipient_dek_generation IS NULL AND email_recipient_aad_version IS NULL AND email_recipient_nonce IS NULL AND email_recipient_ciphertext IS NULL AND email_recipient_tag IS NULL)
);

ALTER TABLE notification_sinks
    ADD COLUMN consecutive_failures integer NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
    ADD COLUMN failure_run_started_at timestamptz CHECK (failure_run_started_at IS NULL OR isfinite(failure_run_started_at)),
    ADD COLUMN paused_at timestamptz CHECK (paused_at IS NULL OR isfinite(paused_at)),
    ADD CONSTRAINT notification_sinks_failure_run_check CHECK (
        (consecutive_failures = 0 OR failure_run_started_at IS NOT NULL)
        AND (paused_at IS NULL OR failure_run_started_at IS NOT NULL)
    );

CREATE TABLE notification_paused_drops (
    sink_id uuid NOT NULL REFERENCES notification_sinks (id) ON DELETE CASCADE,
    event_record_id uuid NOT NULL,
    dropped_at timestamptz NOT NULL CHECK (isfinite(dropped_at)),
    PRIMARY KEY (sink_id, event_record_id)
);

INSERT INTO notification_event_catalogue (event_type, display_name) VALUES
    ('operation.completed', 'Operation completed'),
    ('endpoint.unenrolled', 'Device unenrolled'),
    ('inventory.changed', 'Device inventory changed'),
    ('group.member-joined', 'Device joined a group'),
    ('group.member-left', 'Device left a group')
ON CONFLICT (event_type) DO NOTHING;

CREATE TABLE notification_event_records (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    event_type text NOT NULL REFERENCES notification_event_catalogue (event_type),
    occurred_at timestamptz NOT NULL CHECK (isfinite(occurred_at)),
    subject_kind text CHECK (subject_kind IN ('device', 'enrolment', 'operation', 'group')),
    subject_id uuid CHECK (subject_id IS NULL OR subject_id <> '00000000-0000-0000-0000-000000000000'),
    related_kind text CHECK (related_kind IN ('device', 'enrolment', 'operation', 'group')),
    related_id uuid CHECK (related_id IS NULL OR related_id <> '00000000-0000-0000-0000-000000000000'),
    CHECK ((subject_kind IS NULL) = (subject_id IS NULL)),
    CHECK ((related_kind IS NULL) = (related_id IS NULL))
);

ALTER TABLE notification_audit_events
    DROP CONSTRAINT notification_audit_events_action_check,
    DROP CONSTRAINT notification_audit_events_target_check;
ALTER TABLE notification_audit_events
    ADD CONSTRAINT notification_audit_events_action_check CHECK (
        action IN (
            'sink-created',
            'sink-updated',
            'sink-deleted',
            'sink-test-fired',
            'sink-resumed',
            'subscription-created',
            'subscription-deleted'
        )
    ),
    ADD CONSTRAINT notification_audit_events_target_check CHECK (
        (action IN ('sink-created', 'sink-updated', 'sink-deleted', 'sink-test-fired', 'sink-resumed') AND sink_id IS NOT NULL AND subscription_id IS NULL)
        OR (action IN ('subscription-created', 'subscription-deleted') AND subscription_id IS NOT NULL AND sink_id IS NULL)
    ) NOT VALID;

REVOKE ALL ON notification_event_records, notification_paused_drops FROM PUBLIC;
GRANT SELECT, INSERT ON notification_event_records, notification_paused_drops TO brewmdm_app;