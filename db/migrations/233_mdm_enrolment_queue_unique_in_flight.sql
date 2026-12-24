-- brewmdm-migration: 233
-- from-digest: 9055c4a9873ab543701276ec29dc66183c27be6c371fe065e0a7ce3338024d5d
-- to-digest: cafd2c5f3e84be967d49dbd5b97e8e8515b584b293c3698fa6862caa12661a78

-- Park any expired in-flight rows and requeue any remaining duplicate
-- in-flight rows before enforcing one in-flight command per enrolment.
WITH expired_in_flight AS (
    UPDATE mdm_enrolment_queue AS queue_entry
    SET state = 'parked',
        parked_at = clock_timestamp(),
        park_reason = 'expired',
        updated_at = clock_timestamp()
    FROM mdm_commands AS command
    WHERE command.id = queue_entry.command_id
      AND queue_entry.state = 'in_flight'
      AND command.expires_at <= clock_timestamp()
    RETURNING queue_entry.id
)
INSERT INTO mdm_command_queue_alarms (queue_id, alarm_kind)
SELECT id, 'expired'
FROM expired_in_flight
ON CONFLICT (queue_id, alarm_kind) DO NOTHING;

WITH ranked_in_flight AS (
    SELECT id,
           ROW_NUMBER() OVER (
               PARTITION BY enrolment_id
               ORDER BY sent_at DESC NULLS LAST, updated_at DESC, queue_position DESC, id DESC
           ) AS row_rank
    FROM mdm_enrolment_queue
    WHERE state = 'in_flight'
)
UPDATE mdm_enrolment_queue AS queue_entry
SET state = 'queued',
    updated_at = clock_timestamp()
FROM ranked_in_flight
WHERE queue_entry.id = ranked_in_flight.id
  AND ranked_in_flight.row_rank > 1;

CREATE UNIQUE INDEX mdm_enrolment_queue_one_in_flight_idx
    ON mdm_enrolment_queue (enrolment_id)
    WHERE state = 'in_flight';
