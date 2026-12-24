-- MDM commands are immutable payloads. Queue delivery, results and status
-- history are keyed through mdm_enrolments.id, never a channel identifier.
CREATE TABLE mdm_commands (
    id uuid PRIMARY KEY,
    command_uuid varchar(255) NOT NULL UNIQUE CHECK (length(command_uuid) > 0),
    request_type varchar(255) NOT NULL CHECK (length(request_type) > 0),
    raw_payload bytea NOT NULL CHECK (octet_length(raw_payload) > 0),
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE mdm_enrolment_queue (
    id uuid PRIMARY KEY,
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    command_id uuid NOT NULL REFERENCES mdm_commands(id) ON DELETE RESTRICT,
    queue_position bigint NOT NULL CHECK (queue_position > 0),
    state text NOT NULL CHECK (state IN ('queued', 'in_flight', 'acknowledged', 'failed', 'parked')),
    sent_at timestamptz,
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    parked_at timestamptz,
    park_reason text,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (enrolment_id, command_id),
    UNIQUE (enrolment_id, queue_position),
    CHECK ((state = 'parked') = (parked_at IS NOT NULL)),
    CHECK ((state = 'parked') = (park_reason IS NOT NULL))
);

-- command_results is the current result projection. It intentionally changes
-- on a later status; mdm_command_result_history retains the whole sequence.
CREATE TABLE mdm_command_results (
    queue_id uuid PRIMARY KEY REFERENCES mdm_enrolment_queue(id) ON DELETE CASCADE,
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    command_id uuid NOT NULL REFERENCES mdm_commands(id) ON DELETE RESTRICT,
    status varchar(64) NOT NULL CHECK (length(status) > 0),
    raw_payload bytea NOT NULL,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (enrolment_id, command_id)
);

-- Repeated delivery of the same CommandUUID/status is idempotent. A distinct
-- later status is preserved, so Acknowledged never erases preceding NotNow.
CREATE TABLE mdm_command_result_history (
    id uuid PRIMARY KEY,
    queue_id uuid NOT NULL REFERENCES mdm_enrolment_queue(id) ON DELETE CASCADE,
    status varchar(64) NOT NULL CHECK (length(status) > 0),
    raw_payload bytea NOT NULL,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (queue_id, status)
);

CREATE TABLE mdm_command_queue_alarms (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    queue_id uuid NOT NULL REFERENCES mdm_enrolment_queue(id) ON DELETE CASCADE,
    alarm_kind text NOT NULL CHECK (alarm_kind IN ('expired', 'routing', 'certificate')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (queue_id, alarm_kind)
);

-- This read model makes an unanswered command visible as a NULL status while
-- retaining both the queue state and the current result for operator reads.
CREATE VIEW mdm_enrolment_command_status AS
SELECT queue_entry.enrolment_id,
       command.command_uuid,
       command.request_type,
       queue_entry.state,
       queue_entry.sent_at,
       queue_entry.attempts,
       result.status,
       result.received_at
FROM mdm_enrolment_queue AS queue_entry
JOIN mdm_commands AS command ON command.id = queue_entry.command_id
LEFT JOIN mdm_command_results AS result ON result.queue_id = queue_entry.id;

CREATE INDEX mdm_enrolment_queue_next_idx
    ON mdm_enrolment_queue (enrolment_id, queue_position)
    WHERE state IN ('queued', 'in_flight');
CREATE INDEX mdm_commands_expiry_idx ON mdm_commands (expires_at);
CREATE INDEX mdm_command_result_history_queue_idx
    ON mdm_command_result_history (queue_id, received_at);

REVOKE ALL ON mdm_commands, mdm_enrolment_queue, mdm_command_results,
    mdm_command_result_history, mdm_command_queue_alarms FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_commands, mdm_enrolment_queue, mdm_command_results,
    mdm_command_result_history, mdm_command_queue_alarms TO brewmdm_app;
GRANT UPDATE (state, sent_at, attempts, parked_at, park_reason, updated_at)
    ON mdm_enrolment_queue TO brewmdm_app;
GRANT DELETE ON mdm_enrolment_queue TO brewmdm_app;
GRANT UPDATE (status, raw_payload, received_at) ON mdm_command_results TO brewmdm_app;
GRANT SELECT ON mdm_enrolment_command_status TO brewmdm_app;
