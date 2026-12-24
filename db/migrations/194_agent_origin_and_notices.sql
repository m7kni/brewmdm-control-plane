-- brewmdm-migration: 194
-- from-digest: 422dbb8d13cf6cb2d214c26d67dba992e93acb230e9bebc2e8866b0f46f03468
-- to-digest: 996947959d81477510971bb66c5b4490c6c14f5b6c726ccdf48d7ba08b5f773b

-- The migration authority can bind the private agent origin separately from
-- the browser origin. Schema application does not choose an origin.
ALTER TABLE brewmdm_instance_identity ADD COLUMN agent_origin text
    CHECK (agent_origin IS NULL OR agent_origin <> '');

-- Dark companion notice storage. No serving role has privileges on these
-- tables and no route or sender is composed with them.
CREATE TABLE device_messages (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    target_kind text NOT NULL CHECK (target_kind IN ('device', 'group')),
    target_id uuid NOT NULL CHECK (target_id <> '00000000-0000-0000-0000-000000000000'),
    target_name text NOT NULL CHECK (target_name <> ''),
    title text NOT NULL CHECK (title <> ''),
    body text NOT NULL CHECK (body <> ''),
    deadline_text text CHECK (deadline_text <> ''),
    recipient_count bigint NOT NULL CHECK (recipient_count > 0),
    members_without_agent bigint NOT NULL CHECK (members_without_agent >= 0),
    created_by_user_id uuid NOT NULL REFERENCES users (id),
    created_by_session_id uuid NOT NULL,
    created_at timestamptz NOT NULL CHECK (isfinite(created_at)),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
    idempotency_digest bytea NOT NULL UNIQUE CHECK (octet_length(idempotency_digest) = 32),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    withdrawn_by_user_id uuid REFERENCES users (id),
    withdrawn_at timestamptz CHECK (withdrawn_at IS NULL OR isfinite(withdrawn_at)),
    CONSTRAINT device_messages_expiry_check CHECK (expires_at > created_at),
    CONSTRAINT device_messages_device_target_check CHECK (target_kind = 'group' OR (recipient_count = 1 AND members_without_agent = 0)),
    CONSTRAINT device_messages_withdrawal_check CHECK ((withdrawn_by_user_id IS NULL) = (withdrawn_at IS NULL)
        AND (withdrawn_at IS NULL OR withdrawn_at >= created_at))
);
CREATE INDEX device_messages_created_idx ON device_messages (created_at DESC, id DESC);
CREATE INDEX device_messages_target_idx ON device_messages (target_kind, target_id, created_at DESC, id DESC);

-- delivered_at is when the device's daemon first read the message.
CREATE TABLE device_message_recipients (
    message_id uuid NOT NULL REFERENCES device_messages (id) ON DELETE CASCADE,
    device_id uuid NOT NULL REFERENCES managed_endpoints (id),
    delivered_at timestamptz CHECK (delivered_at IS NULL OR isfinite(delivered_at)),
    PRIMARY KEY (message_id, device_id)
);
CREATE INDEX device_message_recipients_device_idx ON device_message_recipients (device_id, message_id);

-- What one local user of one recipient did with the message. The daemon reports
-- the user; nothing here proves who was at the keyboard.
CREATE TABLE device_message_receipts (
    message_id uuid NOT NULL,
    device_id uuid NOT NULL,
    local_uid bigint NOT NULL CHECK (local_uid > 0),
    displayed_at timestamptz NOT NULL CHECK (isfinite(displayed_at)),
    acknowledged_at timestamptz CHECK (acknowledged_at IS NULL OR (isfinite(acknowledged_at) AND acknowledged_at >= displayed_at)),
    PRIMARY KEY (message_id, device_id, local_uid),
    FOREIGN KEY (message_id, device_id) REFERENCES device_message_recipients (message_id, device_id) ON DELETE CASCADE
);

REVOKE ALL ON device_messages, device_message_recipients, device_message_receipts FROM PUBLIC;
