-- Console-only operational metadata. Neither projection is joined by endpoint,
-- policy, companion, audit, outbox, report, or authorization queries.
CREATE TABLE device_custodian_assignments (
    id uuid PRIMARY KEY,
    device_id uuid NOT NULL REFERENCES managed_endpoints (id),
    label text NOT NULL CHECK (length(label) > 0),
    effective_from timestamptz NOT NULL,
    effective_until timestamptz,
    assigned_by_user_id uuid NOT NULL REFERENCES users (id),
    recorded_at timestamptz NOT NULL,
    CHECK (effective_until IS NULL OR effective_until > effective_from)
);

-- A closed current interval is history; a device can never have two current
-- labels. Assignment transactions close the prior row and insert the next.
CREATE UNIQUE INDEX device_custodian_assignments_one_active
    ON device_custodian_assignments (device_id)
    WHERE effective_until IS NULL;

CREATE INDEX device_custodian_assignments_history
    ON device_custodian_assignments (device_id, effective_from DESC, id DESC);

CREATE TABLE device_operator_note_entries (
    id uuid PRIMARY KEY,
    device_id uuid NOT NULL REFERENCES managed_endpoints (id),
    created_by_user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL,
    current_revision_number bigint NOT NULL CHECK (current_revision_number > 0),
    redacted_at timestamptz,
    redacted_by_user_id uuid REFERENCES users (id),
    CHECK ((redacted_at IS NULL) = (redacted_by_user_id IS NULL))
);

CREATE INDEX device_operator_note_entries_device_created
    ON device_operator_note_entries (device_id, created_at DESC, id DESC);

-- Revision metadata is append-only. A redaction appends its action and clears
-- presentation bodies in the same locked transaction; metadata remains.
CREATE TABLE device_operator_note_revisions (
    id uuid PRIMARY KEY,
    entry_id uuid NOT NULL REFERENCES device_operator_note_entries (id),
    revision_number bigint NOT NULL CHECK (revision_number > 0),
    action text NOT NULL CHECK (action IN ('create', 'supersede', 'redact')),
    body text CHECK (body IS NULL OR length(body) > 0),
    acted_by_user_id uuid NOT NULL REFERENCES users (id),
    acted_at timestamptz NOT NULL,
    UNIQUE (entry_id, revision_number),
    CHECK (
        (action = 'create' AND revision_number = 1)
        OR (action = 'supersede' AND revision_number > 1)
        OR (action = 'redact' AND body IS NULL)
    )
);

CREATE INDEX device_operator_note_revisions_entry
    ON device_operator_note_revisions (entry_id, revision_number DESC);

ALTER TABLE device_operator_note_entries
    ADD CONSTRAINT device_operator_note_entries_current_revision_fkey
    FOREIGN KEY (id, current_revision_number)
    REFERENCES device_operator_note_revisions (entry_id, revision_number)
    DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE device_metadata_mutation_receipts (
    idempotency_digest bytea PRIMARY KEY CHECK (octet_length(idempotency_digest) = 32),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    action text NOT NULL CHECK (action IN ('custodian.assign', 'note.create', 'note.supersede', 'note.redact')),
    device_id uuid NOT NULL REFERENCES managed_endpoints (id),
    subject_id uuid NOT NULL,
    actor_user_id uuid NOT NULL REFERENCES users (id),
    recorded_at timestamptz NOT NULL
);

REVOKE ALL ON device_custodian_assignments, device_operator_note_entries,
    device_operator_note_revisions, device_metadata_mutation_receipts FROM PUBLIC;
GRANT SELECT, INSERT ON device_custodian_assignments TO brewmdm_app;
GRANT UPDATE (effective_until) ON device_custodian_assignments TO brewmdm_app;
GRANT SELECT, INSERT ON device_operator_note_entries TO brewmdm_app;
GRANT UPDATE (current_revision_number, redacted_at, redacted_by_user_id)
    ON device_operator_note_entries TO brewmdm_app;
GRANT SELECT, INSERT ON device_operator_note_revisions TO brewmdm_app;
GRANT UPDATE (body) ON device_operator_note_revisions TO brewmdm_app;
GRANT SELECT, INSERT ON device_metadata_mutation_receipts TO brewmdm_app;
