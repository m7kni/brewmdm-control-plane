-- Product report scheduling persists only encrypted email-identity references;
-- recipient addresses themselves remain solely in user_email_identities.
CREATE TABLE report_schedules (
    id uuid PRIMARY KEY,
    created_by_user_id uuid NOT NULL REFERENCES users (id),
    cadence_seconds bigint NOT NULL CHECK (cadence_seconds > 0),
    window_seconds bigint NOT NULL CHECK (window_seconds > 0),
    next_due_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    lease_generation bigint NOT NULL DEFAULT 0 CHECK (lease_generation >= 0),
    lease_until timestamptz,
    CHECK (updated_at >= created_at),
    CHECK (deleted_at IS NULL OR deleted_at >= created_at)
);

CREATE TABLE report_schedule_types (
    schedule_id uuid NOT NULL REFERENCES report_schedules (id) ON DELETE CASCADE,
    report_type text NOT NULL CHECK (report_type IN (
        'compliance-posture', 'software-inventory', 'policy-violations',
        'operation-outcomes', 'endpoint-update-variants'
    )),
    PRIMARY KEY (schedule_id, report_type)
);

CREATE TABLE report_schedule_recipients (
    schedule_id uuid NOT NULL REFERENCES report_schedules (id) ON DELETE CASCADE,
    email_identity_id uuid NOT NULL REFERENCES user_email_identities (id),
    PRIMARY KEY (schedule_id, email_identity_id)
);

CREATE TABLE report_schedule_mutation_receipts (
    idempotency_digest bytea PRIMARY KEY CHECK (octet_length(idempotency_digest) = 32),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    schedule_id uuid NOT NULL REFERENCES report_schedules (id),
    actor_user_id uuid NOT NULL REFERENCES users (id),
    action text NOT NULL CHECK (action IN ('create', 'update', 'delete')),
    recorded_at timestamptz NOT NULL
);

-- A digest captures the exact generated product facts and recipient identity
-- references for one due occurrence. The shared outbox carries only its ID.
CREATE TABLE report_digests (
    id uuid PRIMARY KEY,
    schedule_id uuid NOT NULL REFERENCES report_schedules (id),
    due_at timestamptz NOT NULL,
    generated_at timestamptz NOT NULL,
    documents jsonb NOT NULL CHECK (jsonb_typeof(documents) = 'array' AND jsonb_array_length(documents) > 0),
    created_at timestamptz NOT NULL,
    UNIQUE (schedule_id, due_at),
    CHECK (generated_at >= due_at),
    CHECK (created_at >= generated_at)
);

CREATE TABLE report_digest_recipients (
    report_digest_id uuid NOT NULL REFERENCES report_digests (id) ON DELETE CASCADE,
    email_identity_id uuid NOT NULL REFERENCES user_email_identities (id),
    state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'leased', 'sent', 'failed')),
    attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    last_attempt_at timestamptz,
    sent_at timestamptz,
    failed_at timestamptz,
    CHECK (
        (state = 'queued' AND attempt_count = 0 AND last_attempt_at IS NULL AND sent_at IS NULL AND failed_at IS NULL)
        OR (state = 'leased' AND attempt_count = 1 AND last_attempt_at IS NOT NULL AND sent_at IS NULL AND failed_at IS NULL)
        OR (state = 'sent' AND attempt_count = 1 AND last_attempt_at IS NOT NULL AND sent_at IS NOT NULL AND failed_at IS NULL)
        OR (state = 'failed' AND attempt_count = 1 AND last_attempt_at IS NOT NULL AND sent_at IS NULL AND failed_at IS NOT NULL)
    ),
    PRIMARY KEY (report_digest_id, email_identity_id)
);

-- Scheduling replay is separate from external-delivery replay. This receipt
-- means the immutable schedule/due digest already owns exactly one outbox row.
CREATE TABLE report_digest_outbox_receipts (
    report_digest_id uuid PRIMARY KEY REFERENCES report_digests (id) ON DELETE CASCADE,
    recorded_at timestamptz NOT NULL
);

REVOKE ALL ON report_schedules, report_schedule_types, report_schedule_recipients,
    report_schedule_mutation_receipts, report_digests, report_digest_recipients,
    report_digest_outbox_receipts FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON report_schedules TO brewmdm_app;
GRANT SELECT, INSERT, DELETE ON report_schedule_types, report_schedule_recipients TO brewmdm_app;
GRANT SELECT, INSERT ON report_schedule_mutation_receipts TO brewmdm_app;
GRANT SELECT, INSERT ON report_digests, report_digest_recipients,
    report_digest_outbox_receipts TO brewmdm_app;
GRANT UPDATE ON report_digest_recipients TO brewmdm_app;
