-- name: CreatePendingEnrollmentClaim :exec
INSERT INTO device_enrollment_claims (
    id, reserved_device_id, reserved_key_id, secret_digest, locator_digest,
    public_key, key_fingerprint, proposed_name, proposed_placement, endpoint_update_variant,
    device_identity_custody, platform, initiation_version, status, created_at, expires_at
) VALUES (
    sqlc.arg(id), sqlc.arg(reserved_device_id), sqlc.arg(reserved_key_id),
    sqlc.arg(secret_digest), sqlc.arg(locator_digest), sqlc.arg(public_key), sqlc.arg(key_fingerprint),
    sqlc.arg(proposed_name), sqlc.narg(proposed_placement), sqlc.arg(endpoint_update_variant), sqlc.arg(device_identity_custody),
    sqlc.arg(platform), sqlc.arg(initiation_version),
    'pending', sqlc.arg(created_at), sqlc.arg(expires_at)
);

-- name: LockProofVerifiedPendingClaim :one
SELECT id, reserved_device_id, reserved_key_id, status, expires_at
FROM device_enrollment_claims
WHERE id = sqlc.arg(id)
  AND status = 'proof_verified'
  AND expires_at > sqlc.arg(now)
FOR UPDATE;

-- name: LockProofVerifiedClaimProjection :one
SELECT id, status, key_fingerprint, proposed_name, proposed_placement, endpoint_update_variant, expires_at
FROM device_enrollment_claims
WHERE locator_digest = sqlc.arg(locator_digest)
  AND status = 'proof_verified'
FOR UPDATE;

-- name: LockProofVerifiedClaimForDecision :one
SELECT id, expires_at
FROM device_enrollment_claims
WHERE id = sqlc.arg(id)
  AND status = 'proof_verified'
FOR UPDATE;

-- name: MarkClaimProofVerified :execrows
UPDATE device_enrollment_claims
SET status = 'proof_verified', key_possession_verified_at = sqlc.arg(verified_at)
WHERE id = sqlc.arg(id) AND status = 'pending';

-- name: ConsumeDeviceAuthenticationChallenge :execrows
UPDATE device_authentication_challenges
SET status = 'consumed', consumed_at = sqlc.arg(consumed_at)
WHERE id = sqlc.arg(id) AND status = 'pending';

-- name: InsertEnrollmentApproval :exec
INSERT INTO device_enrollment_approvals (
    receipt_id, claim_id, owner_user_id, decision, decided_at, idempotency_digest, request_fingerprint
) VALUES (
    sqlc.arg(receipt_id), sqlc.arg(claim_id), sqlc.arg(owner_user_id),
    sqlc.arg(decision), sqlc.arg(decided_at), sqlc.arg(idempotency_digest), sqlc.arg(request_fingerprint)
);

-- name: GetEnrollmentApprovalReplay :one
SELECT receipt_id, claim_id, owner_user_id, decision, decided_at, request_fingerprint
FROM device_enrollment_approvals
WHERE idempotency_digest = sqlc.arg(idempotency_digest)
FOR UPDATE;

-- name: SetEnrollmentClaimDecision :execrows
UPDATE device_enrollment_claims
SET status = sqlc.arg(status)
WHERE id = sqlc.arg(id) AND status = 'proof_verified';

-- name: LockClaimForCompletionReplay :one
SELECT id, endpoint_update_variant, platform, device_identity_custody, initiation_version
FROM device_enrollment_claims
WHERE id = sqlc.arg(id)
  AND secret_digest = sqlc.arg(secret_digest)
FOR UPDATE;

-- name: ConsumeApprovedEnrollmentClaim :execrows
UPDATE device_enrollment_claims
SET status = 'consumed', consumed_at = sqlc.arg(consumed_at)
WHERE id = sqlc.arg(id) AND status = 'approved';
