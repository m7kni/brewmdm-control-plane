CREATE TABLE homebrew_containment_reports (
    device_id uuid NOT NULL REFERENCES managed_endpoints (id),
    execution_id uuid NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    operation text NOT NULL CHECK (operation IN ('install', 'upgrade', 'uninstall')),
    target_kind text NOT NULL CHECK (target_kind IN ('formula', 'cask')),
    target_identity text NOT NULL CHECK (target_identity <> ''),
    effective_revision bigint NOT NULL CHECK (effective_revision >= 0),
    authenticated_envelope_digest text NOT NULL CHECK (authenticated_envelope_digest <> ''),
    plan_digest text NOT NULL CHECK (plan_digest <> ''),
    pre_state_digest text NOT NULL CHECK (pre_state_digest <> ''),
    post_state_digest text CHECK (post_state_digest IS NULL OR post_state_digest <> ''),
    outcome text NOT NULL CHECK (outcome IN (
        'policy-unavailable-or-corrupt',
        'target-denied',
        'prediction-unavailable-or-ambiguous',
        'predicted-member-denied',
        'pre-state-changed',
        'executed-contained',
        'executed-with-admitted-divergence',
        'execution-failed-contained',
        'containment-breach',
        'containment-unknown'
    )),
    compliance_status text NOT NULL CHECK (
        compliance_status IN ('compliant', 'non-compliant')
        AND (outcome NOT IN ('containment-breach', 'containment-unknown') OR compliance_status = 'non-compliant')
    ),
    accepted_at timestamptz NOT NULL,
    PRIMARY KEY (device_id, execution_id)
);

CREATE TABLE homebrew_containment_unexpected_changes (
    device_id uuid NOT NULL,
    execution_id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('formula', 'cask')),
    identity text NOT NULL CHECK (identity <> ''),
    change_kind text NOT NULL CHECK (change_kind IN ('added', 'changed', 'removed')),
    admission text NOT NULL CHECK (admission IN ('admitted', 'denied')),
    PRIMARY KEY (device_id, execution_id, kind, identity),
    FOREIGN KEY (device_id, execution_id)
        REFERENCES homebrew_containment_reports (device_id, execution_id)
);

CREATE TABLE device_homebrew_compliance_state (
    device_id uuid PRIMARY KEY REFERENCES managed_endpoints (id),
    status text NOT NULL CHECK (status IN ('compliant', 'non-compliant')),
    first_violation_at timestamptz,
    last_violation_at timestamptz,
    latest_execution_id uuid NOT NULL,
    latest_outcome text NOT NULL CHECK (latest_outcome IN (
        'policy-unavailable-or-corrupt',
        'target-denied',
        'prediction-unavailable-or-ambiguous',
        'predicted-member-denied',
        'pre-state-changed',
        'executed-contained',
        'executed-with-admitted-divergence',
        'execution-failed-contained',
        'containment-breach',
        'containment-unknown'
    )),
    updated_at timestamptz NOT NULL,
    FOREIGN KEY (device_id, latest_execution_id)
        REFERENCES homebrew_containment_reports (device_id, execution_id),
    CHECK (
        (status = 'compliant' AND first_violation_at IS NULL AND last_violation_at IS NULL)
        OR
        (status = 'non-compliant' AND first_violation_at IS NOT NULL AND last_violation_at IS NOT NULL
            AND first_violation_at <= last_violation_at)
    ),
    CHECK (latest_outcome NOT IN ('containment-breach', 'containment-unknown') OR status = 'non-compliant')
);

REVOKE ALL ON homebrew_containment_reports, homebrew_containment_unexpected_changes,
    device_homebrew_compliance_state FROM PUBLIC;
GRANT SELECT, INSERT ON homebrew_containment_reports, homebrew_containment_unexpected_changes TO brewmdm_app;
GRANT SELECT, INSERT ON device_homebrew_compliance_state TO brewmdm_app;
GRANT UPDATE (status, first_violation_at, last_violation_at, latest_execution_id,
    latest_outcome, updated_at) ON device_homebrew_compliance_state TO brewmdm_app;
