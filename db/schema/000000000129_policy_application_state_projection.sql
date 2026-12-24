-- Absence is an explicit console projection, never an inferred failure.
CREATE VIEW policy_application_state_projection AS
SELECT delivery.endpoint_id,
       delivery.effective_revision,
       COALESCE(ack.outcome, 'unknown') AS application_state,
       ack.reason,
       ack.occurred_at,
       ack.received_at
FROM (
    SELECT DISTINCT endpoint_id, effective_revision
    FROM brewfile_execution_history
    WHERE event = 'policy-delivered' AND effective_revision IS NOT NULL
) AS delivery
LEFT JOIN LATERAL (
    SELECT outcome, reason, occurred_at, received_at
    FROM policy_application_acknowledgements
    WHERE endpoint_id = delivery.endpoint_id
      AND effective_revision = delivery.effective_revision
    ORDER BY received_at DESC, acknowledgement_id DESC
    LIMIT 1
) AS ack ON TRUE;

REVOKE ALL ON policy_application_state_projection FROM PUBLIC;
GRANT SELECT ON policy_application_state_projection TO brewmdm_app;
