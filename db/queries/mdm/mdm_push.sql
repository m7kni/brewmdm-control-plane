-- The caller holds the locks for the exact dispatch claim that got this reply.
-- name: UpsertMDMPushObservation :exec
INSERT INTO mdm_push_observations (enrolment_id, outcome, reason_class, observed_at)
VALUES (sqlc.arg(enrolment_id), sqlc.arg(outcome), sqlc.narg(reason_class), clock_timestamp())
ON CONFLICT (enrolment_id) DO UPDATE
SET outcome = EXCLUDED.outcome,
    reason_class = EXCLUDED.reason_class,
    observed_at = EXCLUDED.observed_at;

-- Push failures are compared with the current token while the enrolment row
-- is locked. A TokenUpdate that races the APNs response wins when it changes
-- the token, so an old response cannot clear the replacement token.
-- name: MarkMDMEnrolmentPushTokenDead :one
UPDATE mdm_enrolments
SET enabled = false,
    token_update_tally = 0,
    topic = NULL,
    push_magic = NULL,
    token_hex = NULL,
    updated_at = sqlc.arg(updated_at)
WHERE id = sqlc.arg(id)
  AND enabled
  AND topic = sqlc.arg(topic)
  AND token_hex = sqlc.arg(token_hex)
RETURNING id, last_seen_at;

-- name: LockMDMEnrolmentForPushIncident :one
SELECT id, enabled, topic, token_hex, token_update_tally, last_seen_at
FROM mdm_enrolments
WHERE id = sqlc.arg(id)
FOR UPDATE;

-- The token-dead audit fact is the durable inactivity start. A later
-- TokenUpdate advances last_seen_at and makes this candidate ineligible.
-- name: ListMDMEnrolmentsPastPushInactivityThreshold :many
SELECT enrolment.id,
       dead.occurred_at AS inactivity_started_at
FROM mdm_enrolments AS enrolment
JOIN LATERAL (
    SELECT occurred_at
    FROM audit_events
    WHERE event_type = 'mdm.push.token-dead'
      AND subject_id = enrolment.id
    ORDER BY occurred_at DESC, id DESC
    LIMIT 1
) AS dead ON true
WHERE NOT enrolment.enabled
  AND enrolment.last_seen_at <= dead.occurred_at
  AND dead.occurred_at <= clock_timestamp() - sqlc.arg(threshold)::interval
  AND NOT EXISTS (
      SELECT 1
      FROM audit_events AS inactive
      WHERE inactive.event_type = 'mdm.enrolment.inactive'
        AND inactive.subject_id = enrolment.id
        AND (inactive.data->>'inactivityStartedAt')::timestamptz = dead.occurred_at
  )
ORDER BY dead.occurred_at, enrolment.id;

-- name: LockMDMPushCertificateForAlarm :one
SELECT credential_kind, expires_at
FROM mdm_instance_credentials
WHERE credential_kind = 'push-certificate'
FOR UPDATE;
