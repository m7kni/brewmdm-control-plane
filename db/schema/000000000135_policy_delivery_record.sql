-- A policy delivery is a control-plane fact independent of optional compiled
-- Brewfile history.  Effective revisions remain distinct even when their
-- canonical policy payloads are identical.
CREATE TABLE policy_delivery_records (
    endpoint_id uuid NOT NULL REFERENCES managed_endpoints (id) ON DELETE CASCADE,
    effective_revision bigint NOT NULL CHECK (effective_revision > 0),
    baseline_revision bigint NOT NULL REFERENCES policy_baselines (revision),
    delivered_at timestamptz NOT NULL,
    PRIMARY KEY (endpoint_id, effective_revision)
);

CREATE INDEX policy_delivery_records_endpoint_delivered_idx
    ON policy_delivery_records (endpoint_id, delivered_at DESC);

-- Preserve delivery facts recorded before this independent ledger existed.
-- The effective bundle is authoritative for the baseline coordinate; the
-- Brewfile history contributes only the original delivery time.
INSERT INTO policy_delivery_records (
    endpoint_id,
    effective_revision,
    baseline_revision,
    delivered_at
)
SELECT history.endpoint_id,
       history.effective_revision,
       bundle.baseline_revision,
       min(history.recorded_at)
FROM brewfile_execution_history AS history
JOIN policy_effective_bundles AS bundle
  ON bundle.device_id = history.endpoint_id
 AND bundle.effective_revision = history.effective_revision
WHERE history.event = 'policy-delivered'
  AND history.effective_revision IS NOT NULL
GROUP BY history.endpoint_id,
         history.effective_revision,
         bundle.baseline_revision;

CREATE OR REPLACE VIEW policy_application_state_projection AS
SELECT delivery.endpoint_id,
       delivery.effective_revision,
       COALESCE(ack.outcome, 'unknown') AS application_state,
       ack.reason,
       ack.occurred_at,
       ack.received_at
FROM policy_delivery_records AS delivery
LEFT JOIN LATERAL (
    SELECT outcome, reason, occurred_at, received_at
    FROM policy_application_acknowledgements
    WHERE endpoint_id = delivery.endpoint_id
      AND effective_revision = delivery.effective_revision
    ORDER BY received_at DESC, acknowledgement_id DESC
    LIMIT 1
) AS ack ON TRUE;

REVOKE ALL ON policy_delivery_records FROM PUBLIC;
GRANT SELECT, INSERT ON policy_delivery_records TO brewmdm_app;
