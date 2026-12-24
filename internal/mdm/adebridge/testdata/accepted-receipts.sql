-- Local observation evidence only: this does not grant hardware identity or
-- enrolment authority. Legacy observations are deliberately not backfilled.
-- The attempt is committed before the page transaction. Rollback, cancellation
-- or process loss therefore cannot leave an earlier success looking current.
CREATE TABLE mdm_ade_sync_attempts (
    attempt_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    server_id varchar(255) NOT NULL CHECK (length(server_id) > 0),
    credential_version varchar(255) NOT NULL CHECK (length(credential_version) > 0)
);
CREATE INDEX mdm_ade_sync_attempts_scope ON mdm_ade_sync_attempts(server_id, credential_version, attempt_id);

CREATE TABLE mdm_ade_sync_receipts (
    receipt_id uuid PRIMARY KEY,
    attempt_id bigint NOT NULL UNIQUE REFERENCES mdm_ade_sync_attempts(attempt_id),
    server_id varchar(255) NOT NULL REFERENCES mdm_ade_sync_state(server_id),
    credential_version varchar(255) NOT NULL CHECK (length(credential_version) > 0),
    baseline_receipt_id uuid NOT NULL REFERENCES mdm_ade_sync_receipts(receipt_id),
    predecessor_receipt_id uuid REFERENCES mdm_ade_sync_receipts(receipt_id),
    full_fetch boolean NOT NULL,
    sync_started_at timestamptz NOT NULL,
    sync_completed_at timestamptz NOT NULL,
    CHECK (sync_started_at <= sync_completed_at),
    CHECK ((full_fetch AND baseline_receipt_id = receipt_id AND predecessor_receipt_id IS NULL)
        OR (NOT full_fetch AND baseline_receipt_id <> receipt_id AND predecessor_receipt_id IS NOT NULL))
);

ALTER TABLE mdm_ade_sync_state ADD COLUMN bridge_receipt_id uuid REFERENCES mdm_ade_sync_receipts(receipt_id);
-- Fresh observation metadata is separate from effective provider facts: an
-- idempotent replay may refresh readback custody without changing those facts.
CREATE TABLE mdm_ade_bridge_readbacks (
    server_id varchar(255) NOT NULL REFERENCES mdm_ade_sync_state(server_id),
    serial_number varchar(127) NOT NULL CHECK (length(serial_number) > 0),
    receipt_id uuid NOT NULL REFERENCES mdm_ade_sync_receipts(receipt_id) DEFERRABLE INITIALLY DEFERRED,
    PRIMARY KEY (server_id, serial_number)
);
ALTER TABLE mdm_ade_profiles ADD COLUMN defined_credential_version varchar(255);
ALTER TABLE mdm_ade_profile_assignments ADD COLUMN credential_version varchar(255);

-- A command's exact intent is committed under the server-state fence BEFORE
-- provider work. Absence of its atomic completion remains uncertain indefinitely,
-- across credential versions. There is deliberately no expiry/recovery writer.
CREATE TABLE mdm_ade_assignment_intents (
    intent_id uuid PRIMARY KEY,
    command_order bigint GENERATED ALWAYS AS IDENTITY UNIQUE NOT NULL,
    server_id varchar(255) NOT NULL REFERENCES mdm_ade_sync_state(server_id),
    credential_version varchar(255) NOT NULL CHECK (length(credential_version) > 0),
    profile_uuid varchar(255) NOT NULL CHECK (length(profile_uuid) > 0),
    serials text[] NOT NULL CHECK (cardinality(serials) BETWEEN 1 AND 1000),
    attempt integer NOT NULL CHECK (attempt BETWEEN 1 AND 3),
    registered_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX mdm_ade_assignment_intents_scope ON mdm_ade_assignment_intents(server_id, command_order);
CREATE TABLE mdm_ade_assignment_completions (
    intent_id uuid PRIMARY KEY REFERENCES mdm_ade_assignment_intents(intent_id),
    completed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE mdm_ade_profile_assignments ADD COLUMN intent_id uuid REFERENCES mdm_ade_assignment_intents(intent_id);

CREATE TABLE mdm_ade_bridge_assignment_receipts (
    assignment_receipt_id bigint GENERATED ALWAYS AS IDENTITY (SEQUENCE NAME mdm_ade_bridge_assignment_receipt_seq) PRIMARY KEY,
    intent_id uuid REFERENCES mdm_ade_assignment_completions(intent_id),
    UNIQUE (intent_id, serial_number),
    server_id varchar(255) NOT NULL REFERENCES mdm_ade_sync_state(server_id),
    credential_version varchar(255) NOT NULL CHECK (length(credential_version) > 0),
    profile_uuid varchar(255) NOT NULL CHECK (length(profile_uuid) > 0),
    serial_number varchar(127) NOT NULL CHECK (length(serial_number) > 0),
    state text NOT NULL CHECK (state IN ('SUCCESS','THROTTLED','NOT_ACCESSIBLE','FAILED','upstream-rejected')),
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX mdm_ade_bridge_assignment_receipts_scope ON mdm_ade_bridge_assignment_receipts(server_id, credential_version, serial_number, observed_at);

-- Retain each page's relevant claims, not only its deduped current projection.
-- A later matching row must not erase an observed deletion or contradiction.
CREATE TABLE mdm_ade_bridge_observations (
    observation_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    receipt_id uuid NOT NULL REFERENCES mdm_ade_sync_receipts(receipt_id) DEFERRABLE INITIALLY DEFERRED,
    serial_number varchar(127) NOT NULL CHECK (length(serial_number) > 0),
    deleted boolean NOT NULL,
    profile_uuid varchar(255),
    profile_status text
);
CREATE INDEX mdm_ade_bridge_observations_serial ON mdm_ade_bridge_observations(serial_number, receipt_id);
CREATE INDEX mdm_ade_sync_receipts_scope ON mdm_ade_sync_receipts(server_id, credential_version, sync_completed_at);

REVOKE ALL ON mdm_ade_sync_attempts, mdm_ade_sync_receipts, mdm_ade_bridge_observations, mdm_ade_bridge_readbacks, mdm_ade_bridge_assignment_receipts FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_ade_sync_attempts, mdm_ade_sync_receipts, mdm_ade_bridge_observations, mdm_ade_bridge_assignment_receipts TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE ON mdm_ade_bridge_readbacks TO brewmdm_app;
GRANT USAGE ON SEQUENCE mdm_ade_sync_attempts_attempt_id_seq, mdm_ade_bridge_observations_observation_id_seq, mdm_ade_bridge_assignment_receipt_seq TO brewmdm_app;
REVOKE ALL ON mdm_ade_assignment_intents, mdm_ade_assignment_completions FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_ade_assignment_intents, mdm_ade_assignment_completions TO brewmdm_app;
GRANT USAGE ON SEQUENCE mdm_ade_assignment_intents_command_order_seq TO brewmdm_app;
