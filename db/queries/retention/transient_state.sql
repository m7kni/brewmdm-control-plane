-- The physical-row bound is allocation + (cost of the last admitted candidate - 1), which is allocation + 1 for every row this code can create.
-- The head candidate always fits because the prior sum is monotone in (expired_at, id), so the admitted set remains a contiguous prefix.
-- Class-level transaction locks serialize independent scheduler runs; these
-- queries intentionally need only SELECT/DELETE or SELECT/UPDATE privileges.

-- name: DeleteExpiredOIDCAuthorizationAttempts :one
WITH candidates AS MATERIALIZED (SELECT attempt.id FROM oidc_authorization_attempts AS attempt WHERE attempt.expires_at < sqlc.arg(cutoff_at) ORDER BY attempt.expires_at, attempt.id LIMIT sqlc.arg(batch_size)), deleted AS (DELETE FROM oidc_authorization_attempts AS attempt USING candidates WHERE attempt.id = candidates.id RETURNING 1) SELECT count(*)::bigint AS affected_count FROM deleted;

-- Keep expired author sessions unchanged for the three RESTRICT links. The
-- activation-lock reveal challenge's CASCADE does not prevent deletion.
-- name: LockExpiredUnreferencedBrowserSessions :many
SELECT s.id
FROM sessions AS s
WHERE LEAST(s.idle_expires_at, s.absolute_expires_at, COALESCE(s.revoked_at, s.absolute_expires_at)) < sqlc.arg(cutoff_at)::timestamptz
  AND NOT EXISTS (SELECT 1 FROM mdm_layer_assignment_revisions AS a WHERE a.actor_session_id = s.id)
  AND NOT EXISTS (SELECT 1 FROM mdm_layer_group_priority_revisions AS p WHERE p.actor_session_id = s.id)
  AND NOT EXISTS (SELECT 1 FROM mdm_correlation_resolutions AS c WHERE c.actor_session_id = s.id)
ORDER BY LEAST(s.idle_expires_at, s.absolute_expires_at, COALESCE(s.revoked_at, s.absolute_expires_at)), s.id
LIMIT sqlc.arg(batch_size)
FOR UPDATE OF s SKIP LOCKED;

-- Run in a separate READ COMMITTED statement with the candidate locks held.
-- name: DeleteRecheckedExpiredUnreferencedBrowserSessions :one
WITH deleted AS (
    DELETE FROM sessions AS s
    WHERE s.id = ANY(sqlc.arg(session_ids)::uuid[])
      AND LEAST(s.idle_expires_at, s.absolute_expires_at, COALESCE(s.revoked_at, s.absolute_expires_at)) < sqlc.arg(cutoff_at)::timestamptz
      AND NOT EXISTS (SELECT 1 FROM mdm_layer_assignment_revisions AS a WHERE a.actor_session_id = s.id)
      AND NOT EXISTS (SELECT 1 FROM mdm_layer_group_priority_revisions AS p WHERE p.actor_session_id = s.id)
      AND NOT EXISTS (SELECT 1 FROM mdm_correlation_resolutions AS c WHERE c.actor_session_id = s.id)
    RETURNING 1
)
SELECT count(*)::bigint AS affected_count FROM deleted;

-- Device authentication revives a stale key under this exact advisory-lock
-- domain. Retention must take it too, then recheck expiry after the lock; a
-- bulk DELETE could otherwise erase a just-refreshed failure record.
-- name: SelectNextExpiredDeviceAuthorityAdmission :one
SELECT key_digest
FROM device_authority_admission
WHERE expires_at < sqlc.arg(cutoff_at)
ORDER BY expires_at, key_digest
LIMIT 1;

-- name: LockRetentionDeviceAdmissionKey :exec
SELECT pg_advisory_xact_lock(
    hashtextextended('brewmdm.device-admission.v1:' || encode(sqlc.arg(key_digest)::bytea, 'hex'), 0)
);

-- name: DeleteRecheckedExpiredDeviceAuthorityAdmission :one
WITH deleted AS (
    DELETE FROM device_authority_admission
    WHERE key_digest = sqlc.arg(key_digest)
      AND expires_at < sqlc.arg(cutoff_at)
    RETURNING 1
)
SELECT count(*)::bigint AS affected_count FROM deleted;

-- name: DeleteExpiredUnreferencedDeviceAuthenticationChallenges :one
WITH candidates AS MATERIALIZED (SELECT challenge.id FROM device_authentication_challenges AS challenge WHERE challenge.expires_at < sqlc.arg(cutoff_at) AND NOT EXISTS (SELECT 1 FROM device_sessions AS session WHERE session.authentication_challenge_id = challenge.id) ORDER BY challenge.expires_at, challenge.id LIMIT sqlc.arg(batch_size)), deleted AS (DELETE FROM device_authentication_challenges AS challenge USING candidates WHERE challenge.id = candidates.id RETURNING 1) SELECT count(*)::bigint AS affected_count FROM deleted;

-- name: TombstoneExpiredReferencedDeviceAuthenticationChallenges :one
WITH candidates AS MATERIALIZED (SELECT challenge.id FROM device_authentication_challenges AS challenge WHERE challenge.expires_at < sqlc.arg(cutoff_at) AND challenge.status <> 'expired' AND EXISTS (SELECT 1 FROM device_sessions AS session WHERE session.authentication_challenge_id = challenge.id) ORDER BY challenge.expires_at, challenge.id LIMIT sqlc.arg(batch_size)), tombstoned AS (UPDATE device_authentication_challenges AS challenge SET status = 'expired', challenge_digest = sha256(convert_to('brewmdm.retention.device-authentication-challenge.v1:' || challenge.id::text, 'UTF8')), body_digest = sha256(convert_to('brewmdm.retention.device-authentication-body.v1:' || challenge.id::text, 'UTF8')), consumed_at = COALESCE(challenge.consumed_at, sqlc.arg(cutoff_at)) FROM candidates WHERE challenge.id = candidates.id RETURNING 1) SELECT count(*)::bigint AS affected_count FROM tombstoned;

-- An abandoned pre-authorised reservation can retain a claim before there is
-- an approval or receipt. A physical delete would fail the whole sweep.
-- name: DeleteExpiredUnreferencedEnrollmentClaims :one
WITH candidates AS MATERIALIZED (
    SELECT claim.id FROM device_enrollment_claims AS claim
    WHERE claim.expires_at < sqlc.arg(cutoff_at)
      AND NOT EXISTS (SELECT 1 FROM device_enrollment_approvals AS approval WHERE approval.claim_id = claim.id)
      AND NOT EXISTS (SELECT 1 FROM device_authority_receipts AS receipt WHERE receipt.claim_id = claim.id)
      AND NOT EXISTS (SELECT 1 FROM preauthorized_enrollment_authorization_uses AS use_record WHERE use_record.claim_id = claim.id)
    ORDER BY claim.expires_at, claim.id LIMIT sqlc.arg(batch_size)
), deleted AS (
    DELETE FROM device_enrollment_claims AS claim USING candidates WHERE claim.id = candidates.id RETURNING 1
) SELECT count(*)::bigint AS affected_count FROM deleted;

-- A completed pre-authorised claim still verifies the exact lost-response
-- retry until its endpoint acknowledges or retires, or recovery closes after
-- the endpoint is revoked. Claim age alone must not scrub that verifier.
-- name: TombstoneExpiredReferencedEnrollmentClaims :one
WITH candidates AS MATERIALIZED (
    SELECT claim.id FROM device_enrollment_claims AS claim
    WHERE claim.expires_at < sqlc.arg(cutoff_at) AND claim.status <> 'expired'
      AND (EXISTS (SELECT 1 FROM device_enrollment_approvals AS approval WHERE approval.claim_id = claim.id)
           OR EXISTS (SELECT 1 FROM device_authority_receipts AS receipt WHERE receipt.claim_id = claim.id)
           OR EXISTS (SELECT 1 FROM preauthorized_enrollment_authorization_uses AS use_record WHERE use_record.claim_id = claim.id))
      AND NOT (claim.status = 'consumed' AND EXISTS (
          SELECT 1 FROM preauthorized_enrollment_authorization_uses AS use_record
          WHERE use_record.claim_id = claim.id AND use_record.recovery_closed_at IS NULL
            AND NOT EXISTS (
                SELECT 1 FROM managed_endpoints AS endpoint
                WHERE endpoint.id = use_record.endpoint_id AND endpoint.id = use_record.device_id
                  AND endpoint.enrollment_authorization_use_id = use_record.id
                  AND (endpoint.first_authoritative_activity_at IS NOT NULL OR endpoint.retired_at IS NOT NULL)
            )
      ))
    ORDER BY claim.expires_at, claim.id LIMIT sqlc.arg(batch_size) FOR UPDATE OF claim SKIP LOCKED
), tombstoned AS (
    UPDATE device_enrollment_claims AS claim SET status = 'expired', proposed_name = '[retention-redacted]', proposed_placement = NULL,
        secret_digest = sha256(convert_to('brewmdm.retention.enrollment-claim-secret.v1:' || claim.id::text, 'UTF8')),
        locator_digest = sha256(convert_to('brewmdm.retention.enrollment-claim-locator.v1:' || claim.id::text, 'UTF8')),
        public_key = sha256(convert_to('brewmdm.retention.enrollment-claim-public-key.v1:' || claim.id::text, 'UTF8')),
        key_fingerprint = sha256(convert_to('brewmdm.retention.enrollment-claim-key-fingerprint.v1:' || claim.id::text, 'UTF8')),
        key_possession_verified_at = NULL, consumed_at = NULL
    FROM candidates WHERE claim.id = candidates.id RETURNING 1
) SELECT count(*)::bigint AS affected_count FROM tombstoned;

-- name: DeleteExpiredTerminalRotationReplays :one
WITH candidates AS MATERIALIZED (SELECT replay.locator_digest FROM device_key_rotation_terminal_replays AS replay WHERE replay.expires_at < sqlc.arg(cutoff_at) ORDER BY replay.expires_at, replay.locator_digest LIMIT sqlc.arg(batch_size)), deleted AS (DELETE FROM device_key_rotation_terminal_replays AS replay USING candidates WHERE replay.locator_digest = candidates.locator_digest RETURNING 1) SELECT count(*)::bigint AS affected_count FROM deleted;

-- name: DeleteExpiredRotationChallenges :one
WITH candidates AS MATERIALIZED (SELECT challenge.id FROM device_key_rotation_challenges AS challenge WHERE challenge.expires_at < sqlc.arg(cutoff_at) ORDER BY challenge.expires_at, challenge.id LIMIT sqlc.arg(batch_size)), deleted AS (DELETE FROM device_key_rotation_challenges AS challenge USING candidates WHERE challenge.id = candidates.id RETURNING 1) SELECT count(*)::bigint AS affected_count FROM deleted;

-- name: DeleteExpiredUnreferencedRotationOperations :one
WITH candidates AS MATERIALIZED (SELECT operation.id FROM device_key_rotation_operations AS operation WHERE operation.expires_at < sqlc.arg(cutoff_at) AND NOT EXISTS (SELECT 1 FROM device_key_rotation_terminal_replays AS replay WHERE replay.operation_id = operation.id) AND NOT EXISTS (SELECT 1 FROM device_key_rotation_challenges AS challenge WHERE challenge.operation_id = operation.id) AND NOT EXISTS (SELECT 1 FROM device_sessions AS session WHERE session.lifecycle_operation_id = operation.id) ORDER BY operation.expires_at, operation.id LIMIT sqlc.arg(batch_size)), deleted AS (DELETE FROM device_key_rotation_operations AS operation USING candidates WHERE operation.id = candidates.id RETURNING 1) SELECT count(*)::bigint AS affected_count FROM deleted;

-- name: TombstoneExpiredReferencedRotationOperations :one
WITH candidates AS MATERIALIZED (SELECT operation.id FROM device_key_rotation_operations AS operation WHERE operation.expires_at < sqlc.arg(cutoff_at) AND operation.status <> 'expired' AND (EXISTS (SELECT 1 FROM device_key_rotation_terminal_replays AS replay WHERE replay.operation_id = operation.id) OR EXISTS (SELECT 1 FROM device_key_rotation_challenges AS challenge WHERE challenge.operation_id = operation.id) OR EXISTS (SELECT 1 FROM device_sessions AS session WHERE session.lifecycle_operation_id = operation.id)) ORDER BY operation.expires_at, operation.id LIMIT sqlc.arg(batch_size)), tombstoned AS (UPDATE device_key_rotation_operations AS operation SET status = 'expired', proposed_public_key = sha256(convert_to('brewmdm.retention.rotation-public-key.v1:' || operation.id::text, 'UTF8')), proposed_key_fingerprint = sha256(convert_to('brewmdm.retention.rotation-key-fingerprint.v1:' || operation.id::text, 'UTF8')), initiation_body_digest = sha256(convert_to('brewmdm.retention.rotation-body.v1:' || operation.id::text, 'UTF8')), replaced_at = NULL, completed_at = NULL, request_fingerprint = NULL, receipt = NULL, replacement_session_id = NULL FROM candidates WHERE operation.id = candidates.id RETURNING 1) SELECT count(*)::bigint AS affected_count FROM tombstoned;

-- name: DeleteExpiredUnreferencedDeviceSessions :one
WITH candidates AS MATERIALIZED (SELECT session.id FROM device_sessions AS session WHERE LEAST(session.idle_expires_at, session.absolute_expires_at, COALESCE(session.revoked_at, session.absolute_expires_at)) < sqlc.arg(cutoff_at) AND NOT EXISTS (SELECT 1 FROM device_authority_receipts AS receipt WHERE receipt.session_id = session.id) AND NOT EXISTS (SELECT 1 FROM device_key_rotation_operations AS operation WHERE operation.initiating_session_id = session.id OR operation.replacement_session_id = session.id) AND NOT EXISTS (SELECT 1 FROM policy_bootstrap_entitlements AS entitlement WHERE entitlement.enrollment_session_id = session.id) ORDER BY LEAST(session.idle_expires_at, session.absolute_expires_at, COALESCE(session.revoked_at, session.absolute_expires_at)), session.id LIMIT sqlc.arg(batch_size)), deleted AS (DELETE FROM device_sessions AS session USING candidates WHERE session.id = candidates.id RETURNING 1) SELECT count(*)::bigint AS affected_count FROM deleted;

-- name: TombstoneExpiredReferencedDeviceSessions :one
WITH candidates AS MATERIALIZED (SELECT session.id FROM device_sessions AS session WHERE LEAST(session.idle_expires_at, session.absolute_expires_at, COALESCE(session.revoked_at, session.absolute_expires_at)) < sqlc.arg(cutoff_at) AND session.status <> 'expired' AND (EXISTS (SELECT 1 FROM device_authority_receipts AS receipt WHERE receipt.session_id = session.id) OR EXISTS (SELECT 1 FROM device_key_rotation_operations AS operation WHERE operation.initiating_session_id = session.id OR operation.replacement_session_id = session.id) OR EXISTS (SELECT 1 FROM policy_bootstrap_entitlements AS entitlement WHERE entitlement.enrollment_session_id = session.id)) ORDER BY LEAST(session.idle_expires_at, session.absolute_expires_at, COALESCE(session.revoked_at, session.absolute_expires_at)), session.id LIMIT sqlc.arg(batch_size)), tombstoned AS (UPDATE device_sessions AS session SET status = 'expired', token_digest = sha256(convert_to('brewmdm.retention.device-session.v1:' || session.id::text, 'UTF8')) FROM candidates WHERE session.id = candidates.id RETURNING 1) SELECT count(*)::bigint AS affected_count FROM tombstoned;

-- name: DeleteExpiredDeviceSessionsWithOnlyDeviceSessionReceipts :one
WITH eligible AS MATERIALIZED (SELECT session.id AS id, LEAST(session.idle_expires_at, session.absolute_expires_at, COALESCE(session.revoked_at, session.absolute_expires_at)) AS expired_at, (count(receipt.idempotency_digest) + 1)::bigint AS deleted_rows FROM device_sessions AS session JOIN device_authority_receipts AS receipt ON receipt.session_id = session.id AND receipt.operation = 'device-session' WHERE LEAST(session.idle_expires_at, session.absolute_expires_at, COALESCE(session.revoked_at, session.absolute_expires_at)) < sqlc.arg(cutoff_at) AND NOT EXISTS (SELECT 1 FROM device_authority_receipts AS other_receipt WHERE other_receipt.session_id = session.id AND other_receipt.operation <> 'device-session') AND NOT EXISTS (SELECT 1 FROM device_key_rotation_operations AS operation WHERE operation.initiating_session_id = session.id OR operation.replacement_session_id = session.id) AND NOT EXISTS (SELECT 1 FROM policy_bootstrap_entitlements AS entitlement WHERE entitlement.enrollment_session_id = session.id) GROUP BY session.id, session.idle_expires_at, session.absolute_expires_at, session.revoked_at ORDER BY LEAST(session.idle_expires_at, session.absolute_expires_at, COALESCE(session.revoked_at, session.absolute_expires_at)), session.id LIMIT sqlc.arg(batch_size)), candidates AS MATERIALIZED (SELECT eligible.id AS id FROM eligible WHERE (SELECT COALESCE(sum(prior.deleted_rows), 0) FROM eligible AS prior WHERE (prior.expired_at, prior.id) < (eligible.expired_at, eligible.id)) < sqlc.arg(batch_size)), deleted_receipts AS (DELETE FROM device_authority_receipts AS receipt USING candidates WHERE receipt.session_id = candidates.id AND receipt.operation = 'device-session' RETURNING 1), deleted_sessions AS (DELETE FROM device_sessions AS session USING candidates, deleted_receipts WHERE session.id = candidates.id RETURNING 1) SELECT ((SELECT count(*) FROM deleted_receipts) + (SELECT count(*) FROM deleted_sessions))::bigint AS affected_count;
