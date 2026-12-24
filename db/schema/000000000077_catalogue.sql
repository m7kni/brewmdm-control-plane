-- Catalogue entries are deliberately never persisted. They are a read-time
-- projection of an active policy and the endpoint-owned inventory metadata.
-- The only durable catalogue state is a request and its immutable proposal.
CREATE TABLE catalogue_requests (
    id uuid PRIMARY KEY,
    package_kind text NOT NULL CHECK (package_kind IN ('formula', 'cask')),
    package_identity text NOT NULL CHECK (package_identity <> ''),
    creator_kind text NOT NULL CHECK (creator_kind IN ('console-user', 'device-self-service')),
    creator_user_id uuid REFERENCES users (id),
    creator_device_id uuid REFERENCES managed_endpoints (id),
    requester_local_uid bigint,
    requester_audit_session_id bigint,
    justification text NOT NULL CHECK (justification <> ''),
    state text NOT NULL CHECK (state IN ('pending', 'approved', 'rejected', 'withdrawn')),
    created_at timestamptz NOT NULL,
    state_changed_at timestamptz NOT NULL,
    state_changed_by_user_id uuid REFERENCES users (id),
    rejection_reason text,
    CHECK (state_changed_at >= created_at),
    CHECK (
        (creator_kind = 'console-user'
            AND creator_user_id IS NOT NULL
            AND creator_device_id IS NULL
            AND requester_local_uid IS NULL
            AND requester_audit_session_id IS NULL)
        OR
        (creator_kind = 'device-self-service'
            AND creator_user_id IS NULL
            AND creator_device_id IS NOT NULL
            AND requester_local_uid IS NOT NULL
            AND requester_local_uid > 0
            AND requester_audit_session_id IS NOT NULL
            AND requester_audit_session_id >= 0)
    ),
    CHECK (
        (state IN ('pending', 'withdrawn')
            AND state_changed_by_user_id IS NULL
            AND rejection_reason IS NULL)
        OR
        (state = 'approved'
            AND state_changed_by_user_id IS NOT NULL
            AND rejection_reason IS NULL)
        OR
        (state = 'rejected'
            AND state_changed_by_user_id IS NOT NULL
            AND rejection_reason IS NOT NULL
            AND rejection_reason <> '')
    )
);

-- An approved request is an immutable, unactivated policy proposal. The
-- proposal is locked to the active baseline the approver observed so it can
-- never masquerade as a one-off package exception or an activated revision.
CREATE TABLE catalogue_request_policy_proposals (
    id uuid PRIMARY KEY,
    request_id uuid NOT NULL UNIQUE REFERENCES catalogue_requests (id),
    active_baseline_id uuid NOT NULL,
    active_baseline_revision bigint NOT NULL CHECK (active_baseline_revision > 0),
    canonical_payload bytea NOT NULL CHECK (octet_length(canonical_payload) > 0),
    canonical_payload_digest bytea NOT NULL CHECK (octet_length(canonical_payload_digest) = 32),
    proposed_by_user_id uuid NOT NULL REFERENCES users (id),
    proposed_at timestamptz NOT NULL,
    FOREIGN KEY (active_baseline_revision, active_baseline_id)
        REFERENCES policy_baselines (revision, id)
);

ALTER TABLE catalogue_requests
    ADD COLUMN proposed_policy_revision_id uuid
        REFERENCES catalogue_request_policy_proposals (id);

ALTER TABLE catalogue_requests
    ADD CONSTRAINT catalogue_requests_terminal_projection
    CHECK (
        (state = 'approved' AND proposed_policy_revision_id IS NOT NULL)
        OR (state <> 'approved' AND proposed_policy_revision_id IS NULL)
    );

-- Request mutation receipts provide exact replay/conflict detection without
-- retaining raw browser idempotency keys.
CREATE TABLE catalogue_request_mutation_receipts (
    idempotency_digest bytea PRIMARY KEY CHECK (octet_length(idempotency_digest) = 32),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    request_id uuid NOT NULL REFERENCES catalogue_requests (id),
    actor_user_id uuid REFERENCES users (id),
    action text NOT NULL CHECK (action IN ('create', 'approve', 'reject', 'withdraw')),
    recorded_at timestamptz NOT NULL
);

CREATE INDEX catalogue_requests_pending_created_idx
    ON catalogue_requests (created_at, id)
    WHERE state = 'pending';
CREATE INDEX catalogue_requests_creator_user_idx
    ON catalogue_requests (creator_user_id, created_at DESC, id DESC)
    WHERE creator_kind = 'console-user';
CREATE INDEX catalogue_requests_creator_device_idx
    ON catalogue_requests (creator_device_id, requester_local_uid, created_at DESC, id DESC)
    WHERE creator_kind = 'device-self-service';

REVOKE ALL ON catalogue_requests, catalogue_request_policy_proposals,
    catalogue_request_mutation_receipts FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON catalogue_requests TO brewmdm_app;
GRANT SELECT, INSERT ON catalogue_request_policy_proposals,
    catalogue_request_mutation_receipts TO brewmdm_app;
