-- Retention receipts are durable, payload-free evidence of one idempotent
-- maintenance batch. The run identifier is supplied by the scheduler and makes a
-- lost response safe to retry without selecting another batch.
CREATE TABLE retention_maintenance_receipts (
    run_id uuid PRIMARY KEY,
    retention_class text NOT NULL CHECK (retention_class IN (
        'raw-inventory-evidence',
        'command-output',
        'normalized-inventory-history',
        'audit-events',
        'transient-auth-device-state'
    )),
    policy_authority_revision bigint NOT NULL CHECK (policy_authority_revision >= 0),
    policy_authority_fingerprint bytea NOT NULL CHECK (octet_length(policy_authority_fingerprint) = 32),
    cutoff_at timestamptz NOT NULL,
    affected_count bigint NOT NULL CHECK (affected_count >= 0),
    completed_at timestamptz NOT NULL
);

-- The singleton runtime policy is the durable authority for the retention
-- worker. Numeric product bounds are deliberately absent from DDL: the Go
-- transaction validates every value against the generated protocol contract
-- before it can write this row. Clean-schema startup seeds the row from those
-- generated defaults, never from copied SQL literals.
CREATE TABLE retention_runtime_policy (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    raw_evidence_retention_days bigint NOT NULL CHECK (raw_evidence_retention_days > 0),
    history_retention_days bigint NOT NULL CHECK (history_retention_days >= 0),
    maintenance_cadence_seconds bigint NOT NULL CHECK (maintenance_cadence_seconds > 0),
    maintenance_batch_size bigint NOT NULL CHECK (maintenance_batch_size > 0),
    revision bigint NOT NULL CHECK (revision > 0),
    updated_by_owner_user_id uuid REFERENCES users(id),
    updated_at timestamptz NOT NULL
);

-- Idempotency material is digest-only. The receipt retains the exact closed
-- policy response so a retry remains stable even after a later revision.
CREATE TABLE retention_runtime_policy_receipts (
    idempotency_digest bytea PRIMARY KEY CHECK (octet_length(idempotency_digest) = 32),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    actor_owner_user_id uuid NOT NULL REFERENCES users(id),
    raw_evidence_retention_days bigint NOT NULL CHECK (raw_evidence_retention_days > 0),
    history_retention_days bigint NOT NULL CHECK (history_retention_days >= 0),
    maintenance_cadence_seconds bigint NOT NULL CHECK (maintenance_cadence_seconds > 0),
    maintenance_batch_size bigint NOT NULL CHECK (maintenance_batch_size > 0),
    revision bigint NOT NULL CHECK (revision > 0),
    updated_at timestamptz NOT NULL
);

REVOKE ALL ON retention_runtime_policy, retention_runtime_policy_receipts FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON retention_runtime_policy TO brewmdm_app;
GRANT SELECT, INSERT ON retention_runtime_policy_receipts TO brewmdm_app;

REVOKE ALL ON retention_maintenance_receipts FROM PUBLIC;
GRANT SELECT, INSERT ON retention_maintenance_receipts TO brewmdm_app;

-- Class-level retention locks serialize this durable cursor with candidate
-- selection. It contains only the next relation slot, never a policy limit or
-- payload identifier, so a restarted worker continues fair progress.
CREATE TABLE retention_maintenance_cursors (
    retention_class text PRIMARY KEY CHECK (retention_class IN (
        'normalized-inventory-history',
        'transient-auth-device-state'
    )),
    next_step integer NOT NULL CHECK (next_step >= 0)
);

REVOKE ALL ON retention_maintenance_cursors FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON retention_maintenance_cursors TO brewmdm_app;

-- The process-wide scheduler owns cadence and lease state, while each domain
-- owns its own batch cursor/receipt. A run ID remains attached to a cursor
-- after a lease expires so recovery retries the exact domain run rather than
-- allocating a fresh batch. Domains are a closed protocol vocabulary.
CREATE TABLE maintenance_domain_cursors (
    domain text PRIMARY KEY CHECK (domain IN (
        'retention',
        'transient',
        'invitation',
        'quota'
    )),
    next_due_at timestamptz NOT NULL,
    overdue_at timestamptz NOT NULL,
    run_id uuid,
    lease_owner uuid,
    lease_expires_at timestamptz,
    CHECK (
        (run_id IS NULL AND lease_owner IS NULL AND lease_expires_at IS NULL)
        OR (run_id IS NOT NULL AND lease_owner IS NOT NULL AND lease_expires_at IS NOT NULL)
        OR (run_id IS NOT NULL AND lease_owner IS NULL AND lease_expires_at IS NULL)
    ),
    CHECK (overdue_at > next_due_at)
);

CREATE TABLE maintenance_domain_runs (
    run_id uuid PRIMARY KEY,
    domain text NOT NULL CHECK (domain IN ('retention', 'transient', 'invitation', 'quota')),
    scheduled_at timestamptz NOT NULL,
    completed_at timestamptz,
    last_failure_class text CHECK (last_failure_class IN (
        'task-failed',
        'run-interrupted',
        'lease-renewal-failed',
        'schedule-invalid',
        'storage-unavailable'
    )),
    last_failed_at timestamptz,
    retention_policy_revision bigint CHECK (retention_policy_revision > 0),
    retention_raw_evidence_days bigint CHECK (retention_raw_evidence_days > 0),
    retention_history_days bigint CHECK (retention_history_days >= 0),
    retention_cadence_seconds bigint CHECK (retention_cadence_seconds > 0),
    retention_batch_size bigint CHECK (retention_batch_size > 0),
    retention_policy_fingerprint bytea CHECK (octet_length(retention_policy_fingerprint) = 32),
    UNIQUE (domain, scheduled_at),
    UNIQUE (domain, run_id),
    CHECK ((last_failure_class IS NULL) = (last_failed_at IS NULL)),
    CHECK (
        (
            retention_policy_revision IS NULL
            AND retention_raw_evidence_days IS NULL
            AND retention_history_days IS NULL
            AND retention_cadence_seconds IS NULL
            AND retention_batch_size IS NULL
            AND retention_policy_fingerprint IS NULL
        ) OR (
            domain = 'retention'
            AND retention_policy_revision IS NOT NULL
            AND retention_raw_evidence_days IS NOT NULL
            AND retention_history_days IS NOT NULL
            AND retention_cadence_seconds IS NOT NULL
            AND retention_batch_size IS NOT NULL
            AND retention_policy_fingerprint IS NOT NULL
        )
    )
);

ALTER TABLE maintenance_domain_cursors
    ADD CONSTRAINT maintenance_domain_cursors_run_domain_fkey
    FOREIGN KEY (domain, run_id) REFERENCES maintenance_domain_runs (domain, run_id);

CREATE INDEX maintenance_domain_runs_latest_idx
    ON maintenance_domain_runs (domain, scheduled_at DESC);
CREATE INDEX maintenance_domain_runs_latest_completed_idx
    ON maintenance_domain_runs (domain, scheduled_at DESC)
    WHERE completed_at IS NOT NULL;
CREATE INDEX maintenance_domain_runs_latest_failure_idx
    ON maintenance_domain_runs (domain, last_failed_at DESC)
    WHERE last_failure_class IS NOT NULL;

REVOKE ALL ON maintenance_domain_cursors, maintenance_domain_runs FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON maintenance_domain_cursors, maintenance_domain_runs TO brewmdm_app;

-- Invitation admission deliberately keeps no maintenance cursor: the single
-- scheduler owns the opaque position and run receipt so an invitation service
-- instance cannot create a competing worker. The cursor contains keyed digests
-- only, never an invitation bearer presentation.
CREATE TABLE maintenance_invitation_admission_cursors (
    domain text PRIMARY KEY CHECK (domain = 'invitation'),
    scope text,
    key_digest bytea,
    invitation_id uuid,
    CHECK (
        (scope IS NULL AND key_digest IS NULL AND invitation_id IS NULL)
        OR (
            scope IN ('global', 'pre-resolution', 'post-resolution')
            AND octet_length(key_digest) = 32
            AND invitation_id IS NOT NULL
        )
    )
);

CREATE TABLE maintenance_invitation_admission_receipts (
    run_id uuid PRIMARY KEY,
    affected_count bigint NOT NULL CHECK (affected_count >= 0),
    completed_at timestamptz NOT NULL
);

REVOKE ALL ON maintenance_invitation_admission_cursors, maintenance_invitation_admission_receipts FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON maintenance_invitation_admission_cursors TO brewmdm_app;
GRANT SELECT, INSERT ON maintenance_invitation_admission_receipts TO brewmdm_app;

-- The application role deliberately receives no delete grant on descriptors,
-- heads, current state, identities or policy state. Retention may remove only
-- bounded raw payloads, normalized history and append-only audit records; it
-- cannot delete their durable inventory/state anchors.
GRANT DELETE ON homebrew_inventory_evidence_payloads TO brewmdm_app;

-- The following physical deletes are narrowly matched to retention classes.
-- Authority rows with durable provenance are tombstoned in-place by the Go
-- service: their live secrets/proofs are replaced, their status is expired, and
-- all original hierarchy foreign keys remain binding for future writes.
GRANT DELETE ON device_homebrew_inventory_package_changes, homebrew_inventory_observations,
    audit_events, outbox_events, webauthn_challenges, sessions, device_authority_admission,
    device_authentication_challenges, device_enrollment_claims,
    device_key_rotation_challenges, device_key_rotation_operations,
    device_key_rotation_terminal_replays, device_sessions,
    oidc_authorization_attempts, email_magic_link_tokens TO brewmdm_app;

-- Every retention candidate scan has an index matching its cutoff predicate
-- and deterministic order. Incoming-FK probes also have a narrow lookup
-- index, so a bounded retention batch does not hide an unbounded discovery
-- scan or sort as the instance grows.
CREATE INDEX retention_raw_inventory_payload_candidates_idx
    ON homebrew_inventory_evidence_payloads (created_at, device_id, evidence_digest);
CREATE INDEX retention_inventory_observation_candidates_idx
    ON homebrew_inventory_observations (accepted_at, device_id, observation_id);
CREATE INDEX retention_inventory_current_observation_idx
    ON device_homebrew_inventory_current_packages (device_id, observation_id);
CREATE INDEX retention_inventory_change_before_observation_idx
    ON device_homebrew_inventory_package_changes (device_id, before_observation_id);
CREATE INDEX retention_outbox_audit_event_id_idx
    ON outbox_events ((payload->>'auditEventId'));

CREATE INDEX retention_webauthn_challenge_candidates_idx
    ON webauthn_challenges (expires_at, id);
CREATE INDEX retention_oidc_attempt_candidates_idx
    ON oidc_authorization_attempts (expires_at, id);
CREATE INDEX retention_browser_session_candidates_idx
    ON sessions ((LEAST(idle_expires_at, absolute_expires_at, COALESCE(revoked_at, absolute_expires_at))), id);
CREATE INDEX retention_device_admission_candidates_idx
    ON device_authority_admission (expires_at, key_digest);
CREATE INDEX retention_device_auth_challenge_candidates_idx
    ON device_authentication_challenges (expires_at, id);
CREATE INDEX retention_enrollment_claim_candidates_idx
    ON device_enrollment_claims (expires_at, id);
CREATE INDEX retention_rotation_replay_candidates_idx
    ON device_key_rotation_terminal_replays (expires_at, locator_digest);
CREATE INDEX retention_rotation_challenge_candidates_idx
    ON device_key_rotation_challenges (expires_at, id);
CREATE INDEX retention_rotation_operation_candidates_idx
    ON device_key_rotation_operations (expires_at, id);
CREATE INDEX retention_device_session_candidates_idx
    ON device_sessions ((LEAST(idle_expires_at, absolute_expires_at, COALESCE(revoked_at, absolute_expires_at))), id);
CREATE INDEX retention_magic_link_candidates_idx
    ON email_magic_link_tokens ((LEAST(expires_at, COALESCE(consumed_at, expires_at), COALESCE(superseded_at, expires_at))), id);

CREATE INDEX retention_authority_receipt_claim_idx
    ON device_authority_receipts (claim_id) WHERE claim_id IS NOT NULL;
CREATE INDEX retention_authority_receipt_session_idx
    ON device_authority_receipts (session_id) WHERE session_id IS NOT NULL;
GRANT DELETE ON device_authority_receipts TO brewmdm_app;
CREATE INDEX retention_rotation_operation_initiating_session_idx
    ON device_key_rotation_operations (initiating_session_id);
CREATE INDEX retention_rotation_operation_replacement_session_idx
    ON device_key_rotation_operations (replacement_session_id) WHERE replacement_session_id IS NOT NULL;
CREATE INDEX retention_device_session_lifecycle_operation_idx
    ON device_sessions (lifecycle_operation_id) WHERE lifecycle_operation_id IS NOT NULL;
CREATE INDEX retention_policy_bootstrap_entitlement_session_idx
    ON policy_bootstrap_entitlements (enrollment_session_id);
