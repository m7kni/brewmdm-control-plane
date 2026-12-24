-- Endpoint-reported application outcomes are deliberately distinct from the
-- first server-delivery history in brewfile_execution_history.
CREATE TABLE policy_application_acknowledgements (
    acknowledgement_id uuid PRIMARY KEY,
    endpoint_id uuid NOT NULL REFERENCES managed_endpoints (id) ON DELETE CASCADE,
    effective_revision bigint NOT NULL CHECK (effective_revision > 0),
    outcome text NOT NULL CHECK (outcome IN ('applied', 'refused', 'failed')),
    reason text,
    occurred_at_wire text NOT NULL CHECK (occurred_at_wire <> ''),
    occurred_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL,
    CHECK ((outcome = 'applied' AND reason IS NULL) OR (outcome IN ('refused', 'failed') AND reason IS NOT NULL AND length(reason) > 0))
);

CREATE INDEX policy_application_acknowledgements_endpoint_revision_idx
    ON policy_application_acknowledgements (endpoint_id, effective_revision, received_at DESC);

CREATE TABLE policy_application_acknowledgement_audits (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    endpoint_id uuid NOT NULL REFERENCES managed_endpoints (id) ON DELETE CASCADE,
    acknowledgement_id uuid NOT NULL,
    effective_revision bigint NOT NULL CHECK (effective_revision > 0),
    disposition text NOT NULL CHECK (disposition IN ('undelivered-revision', 'conflicting-idempotency-reuse')),
    occurred_at timestamptz NOT NULL
);

CREATE INDEX policy_application_acknowledgement_audits_endpoint_occurred_idx
    ON policy_application_acknowledgement_audits (endpoint_id, occurred_at DESC);

REVOKE ALL ON policy_application_acknowledgements, policy_application_acknowledgement_audits FROM PUBLIC;
GRANT SELECT, INSERT ON policy_application_acknowledgements, policy_application_acknowledgement_audits TO brewmdm_app;
