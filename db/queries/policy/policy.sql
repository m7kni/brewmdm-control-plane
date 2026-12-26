-- name: LockPolicyInstance :one
SELECT instance_id, public_origin
FROM brewmdm_instance_identity
WHERE singleton;

-- name: GetPolicyAgentOrigin :one
SELECT agent_origin
FROM brewmdm_instance_identity
WHERE singleton;

-- name: LockPolicyState :one
SELECT current_baseline_revision, active_signing_epoch
FROM policy_state
WHERE singleton
FOR UPDATE;

-- name: LockPolicyStateShared :one
SELECT current_baseline_revision, active_signing_epoch
FROM policy_state
WHERE singleton
FOR SHARE;

-- name: GetActivePolicySigningEpoch :one
SELECT active_signing_epoch
FROM policy_state
WHERE singleton;

-- name: LockPolicyOwnerAuthority :one
SELECT session.fresh_at, session.idle_expires_at, session.absolute_expires_at, assignment.role
FROM sessions AS session
JOIN users AS user_record ON user_record.id = session.user_id
LEFT JOIN access_assignments assignment ON assignment.user_id = user_record.id
WHERE session.id = sqlc.arg(session_id)
  AND session.user_id = sqlc.arg(user_id)
  AND session.scope = 'general'
  AND session.revoked_at IS NULL
  AND user_record.state = 'active' AND user_record.removed_at IS NULL
  AND assignment.role IS NOT NULL
FOR UPDATE OF session, user_record;

-- name: GetPolicyActivationReceipt :one
SELECT idempotency_digest, request_fingerprint, policy_id, revision,
       activated_by_owner_user_id, activated_at
FROM policy_activation_receipts
WHERE idempotency_digest = sqlc.arg(idempotency_digest);

-- name: GetSigningPolicyRoot :one
SELECT epoch, instance_id, public_key, public_key_fingerprint, wrapping_key_version,
       nonce, ciphertext, tag, state, created_at, retired_at
FROM policy_signing_roots
WHERE epoch = sqlc.arg(epoch) AND state IN ('active', 'retiring')
FOR UPDATE;

-- name: GetSigningPolicyRootShared :one
SELECT epoch, instance_id, public_key, public_key_fingerprint, wrapping_key_version,
       nonce, ciphertext, tag, state, created_at, retired_at
FROM policy_signing_roots
WHERE epoch = sqlc.arg(epoch) AND state IN ('active', 'retiring')
FOR SHARE;

-- name: GetPolicyDeviceSigningEpoch :one
-- The key one Mac accepts: the one it enrolled with. A device from before that
-- was recorded accepts the key of its newest policy, or else the active key.
SELECT COALESCE(
    (SELECT entitlement.expected_policy_key_epoch FROM policy_bootstrap_entitlements AS entitlement
     WHERE entitlement.device_id = sqlc.arg(device_id)),
    (SELECT bundle.signing_epoch FROM policy_effective_bundles AS bundle
     WHERE bundle.device_id = sqlc.arg(device_id) ORDER BY bundle.effective_revision DESC LIMIT 1),
    (SELECT state.active_signing_epoch FROM policy_state AS state WHERE state.singleton),
    0)::bigint AS signing_epoch;

-- name: GetScriptRunnerKey :one
-- The key one Mac's script runner holds: the one it last reported, by epoch and
-- fingerprint, or enrolled_epoch until it reports one. The state is empty when
-- this instance has no such key. There is no row for a Mac without a runner.
SELECT COALESCE(root.epoch, 0)::bigint AS epoch, COALESCE(root.state, '')::text AS state
FROM script_work_devices AS runner
JOIN brewmdm_instance_identity AS instance ON instance.singleton
LEFT JOIN policy_signing_roots AS root ON root.instance_id = instance.instance_id
  AND root.epoch = COALESCE((runner.status->>'keyEpoch')::bigint, sqlc.arg(enrolled_epoch)::bigint)
  AND (runner.status->>'keyEpoch' IS NULL OR runner.status->>'keyFingerprint'
    = translate(rtrim(encode(root.public_key_fingerprint, 'base64'), '='), '+/', '-_'))
WHERE runner.device_id = sqlc.arg(device_id) AND runner.status IS NOT NULL;

-- name: ListPolicySigningRoots :many
SELECT epoch, instance_id, public_key, public_key_fingerprint, wrapping_key_version,
       nonce, ciphertext, tag, state, created_at, retired_at
FROM policy_signing_roots
ORDER BY epoch DESC;

-- name: GetActivePolicySigningRoot :one
SELECT epoch, instance_id, public_key, public_key_fingerprint, wrapping_key_version,
       nonce, ciphertext, tag, state, created_at, retired_at
FROM policy_signing_roots
WHERE state = 'active';

-- name: LockPolicySigningRoot :one
SELECT epoch, instance_id, public_key, public_key_fingerprint, wrapping_key_version,
       nonce, ciphertext, tag, state, created_at, retired_at
FROM policy_signing_roots
WHERE epoch = sqlc.arg(epoch)
FOR UPDATE;

-- name: CountPolicyMacsBySigningEpoch :one
-- Active devices that hold one key: in the agent, by the rule of
-- GetPolicyDeviceSigningEpoch, or in the script runner, by its last report,
-- however old: a Mac that is switched off still trusts only that key.
-- Every platform counts, because every active device is issued policy.
SELECT count(*)
FROM managed_endpoints AS mac
WHERE mac.status = 'active'
  AND (COALESCE(
    (SELECT entitlement.expected_policy_key_epoch FROM policy_bootstrap_entitlements AS entitlement
     WHERE entitlement.device_id = mac.id),
    (SELECT bundle.signing_epoch FROM policy_effective_bundles AS bundle
     WHERE bundle.device_id = mac.id ORDER BY bundle.effective_revision DESC LIMIT 1),
    (SELECT state.active_signing_epoch FROM policy_state AS state WHERE state.singleton)
  ) = sqlc.arg(epoch)::bigint
  OR EXISTS (
    SELECT 1 FROM script_work_devices AS runner
    JOIN policy_signing_roots AS root ON root.epoch = (runner.status->>'keyEpoch')::bigint
    WHERE runner.device_id = mac.id AND root.epoch = sqlc.arg(epoch)::bigint
      AND runner.status->>'keyFingerprint'
        = translate(rtrim(encode(root.public_key_fingerprint, 'base64'), '='), '+/', '-_')
  ));

-- name: SetPolicySigningRootRetiring :execrows
UPDATE policy_signing_roots
SET state = 'retiring'
WHERE epoch = sqlc.arg(epoch) AND state = 'active';

-- name: MovePolicySigningEpoch :execrows
UPDATE policy_state
SET active_signing_epoch = sqlc.arg(epoch)
WHERE singleton AND active_signing_epoch = sqlc.arg(expected_epoch);

-- name: InsertPolicyKeyChange :exec
INSERT INTO policy_key_changes (from_epoch, to_epoch, document, changed_at)
VALUES (sqlc.arg(from_epoch), sqlc.arg(to_epoch), sqlc.narg(document), sqlc.arg(changed_at));

-- name: RetirePolicySigningRoot :execrows
UPDATE policy_signing_roots
SET state = 'retired', retired_at = sqlc.arg(retired_at), nonce = NULL, ciphertext = NULL, tag = NULL
WHERE epoch = sqlc.arg(epoch) AND state = 'retiring';

-- name: LockLatestPolicySigningRoot :one
SELECT epoch, state
FROM policy_signing_roots
ORDER BY epoch DESC
LIMIT 1
FOR UPDATE;

-- name: InsertPolicySigningRoot :exec
INSERT INTO policy_signing_roots (
    epoch, instance_id, public_key, public_key_fingerprint, wrapping_key_version,
    nonce, ciphertext, tag, state, created_at
) VALUES (
    sqlc.arg(epoch), sqlc.arg(instance_id), sqlc.arg(public_key), sqlc.arg(public_key_fingerprint),
    sqlc.arg(wrapping_key_version), sqlc.arg(nonce), sqlc.arg(ciphertext), sqlc.arg(tag),
    'active', sqlc.arg(created_at)
);

-- name: SetActivePolicySigningEpoch :one
UPDATE policy_state
SET active_signing_epoch = sqlc.arg(epoch)
WHERE singleton AND active_signing_epoch = 0
RETURNING active_signing_epoch;

-- name: InsertPolicyBaseline :exec
INSERT INTO policy_baselines (
    id, revision, activated_by_owner_user_id, activated_at, signing_epoch,
    canonical_payload, canonical_payload_digest
) VALUES (
    sqlc.arg(id), sqlc.arg(revision), sqlc.arg(activated_by_owner_user_id),
    sqlc.arg(activated_at), sqlc.arg(signing_epoch), sqlc.arg(canonical_payload),
    sqlc.arg(canonical_payload_digest)
);

-- name: InsertPolicyAdministratorContact :exec
INSERT INTO policy_administrator_contacts (baseline_revision, email)
VALUES (sqlc.arg(baseline_revision), sqlc.arg(email));

-- name: AdvancePolicyBaselineRevision :execrows
UPDATE policy_state
SET current_baseline_revision = sqlc.arg(revision)
WHERE singleton AND current_baseline_revision = sqlc.arg(expected_revision);

-- name: InsertPolicyActivationReceipt :exec
INSERT INTO policy_activation_receipts (
    idempotency_digest, request_fingerprint, policy_id, revision,
    activated_by_owner_user_id, activated_at
) VALUES (
    sqlc.arg(idempotency_digest), sqlc.arg(request_fingerprint), sqlc.arg(policy_id),
    sqlc.arg(revision), sqlc.arg(activated_by_owner_user_id), sqlc.arg(activated_at)
);

-- name: LockPolicyEnrollmentAuthority :one
SELECT session.id AS enrollment_session_id, session.device_id, session.key_id,
       session.status AS session_status, session.created_at,
       challenge.purpose AS challenge_purpose, challenge.status AS challenge_status,
       endpoint.status AS endpoint_status, endpoint.authority_version,
       key_record.status AS key_status, key_record.key_fingerprint,
       instance_record.public_origin
FROM device_sessions AS session
JOIN device_authentication_challenges AS challenge
  ON challenge.id = session.authentication_challenge_id
 AND challenge.device_id = session.device_id
 AND challenge.key_id = session.key_id
JOIN managed_endpoints AS endpoint ON endpoint.id = session.device_id
JOIN device_keys AS key_record
  ON key_record.device_id = session.device_id
 AND key_record.id = session.key_id
CROSS JOIN brewmdm_instance_identity AS instance_record
WHERE session.id = sqlc.arg(enrollment_session_id)
  AND session.device_id = sqlc.arg(device_id)
  AND session.key_id = sqlc.arg(key_id)
  AND instance_record.singleton
FOR UPDATE OF challenge;

-- name: InsertPolicyBootstrapEntitlement :exec
INSERT INTO policy_bootstrap_entitlements (
    device_id, key_id, enrollment_session_id, key_fingerprint,
    device_authority_version, expected_policy_key_epoch, canonical_origin, created_at
) VALUES (
    sqlc.arg(device_id), sqlc.arg(key_id), sqlc.arg(enrollment_session_id),
    sqlc.arg(key_fingerprint), sqlc.arg(device_authority_version),
    sqlc.arg(expected_policy_key_epoch), sqlc.arg(canonical_origin), sqlc.arg(created_at)
);

-- name: LockPolicyBootstrapEntitlement :one
SELECT device_id, key_id, enrollment_session_id, key_fingerprint,
       device_authority_version, expected_policy_key_epoch, canonical_origin, created_at, policy_epoch,
       bootstrap_transport, bootstrap_digest, issued_at
FROM policy_bootstrap_entitlements
WHERE device_id = sqlc.arg(device_id)
FOR UPDATE;

-- name: StorePolicyBootstrapIssuance :execrows
UPDATE policy_bootstrap_entitlements
SET policy_epoch = sqlc.arg(policy_epoch),
    bootstrap_transport = sqlc.arg(bootstrap_transport),
    bootstrap_digest = sqlc.arg(bootstrap_digest),
    issued_at = sqlc.arg(issued_at)
WHERE device_id = sqlc.arg(device_id)
  AND policy_epoch IS NULL
  AND bootstrap_transport IS NULL
  AND bootstrap_digest IS NULL
  AND issued_at IS NULL;

-- name: GetCurrentPolicyBaseline :one
SELECT id, revision, activated_by_owner_user_id, activated_at, signing_epoch,
       canonical_payload, canonical_payload_digest
FROM policy_baselines
WHERE revision = sqlc.arg(revision);

-- name: GetPolicyReadAuthority :one
SELECT assignment.role
FROM sessions AS session_record
JOIN users AS user_record ON user_record.id = session_record.user_id
LEFT JOIN access_assignments assignment ON assignment.user_id = user_record.id
WHERE session_record.id = sqlc.arg(session_id)
  AND session_record.user_id = sqlc.arg(user_id)
  AND session_record.scope = 'general'
  AND session_record.revoked_at IS NULL
  AND session_record.idle_expires_at > clock_timestamp()
  AND session_record.absolute_expires_at > clock_timestamp()
  AND user_record.state = 'active' AND user_record.removed_at IS NULL
  AND assignment.role IS NOT NULL;

-- name: GetCurrentPolicyReadBaseline :one
SELECT baseline.id, baseline.revision, baseline.activated_by_owner_user_id,
       baseline.activated_at, baseline.signing_epoch, baseline.canonical_payload,
       baseline.canonical_payload_digest
FROM policy_state AS state
JOIN policy_baselines AS baseline
  ON baseline.revision = state.current_baseline_revision
WHERE state.singleton
  AND state.current_baseline_revision > 0;

-- name: ListPolicyReadBaselines :many
SELECT id, revision, activated_by_owner_user_id, activated_at, signing_epoch,
       canonical_payload, canonical_payload_digest
FROM policy_baselines
WHERE (sqlc.narg(after_revision)::bigint IS NULL OR revision < sqlc.narg(after_revision)::bigint)
ORDER BY revision DESC
LIMIT sqlc.arg(page_limit);

-- name: ListPolicyReadBaselinesForConsole :many
SELECT id, revision, activated_by_owner_user_id, activated_at, signing_epoch,
       canonical_payload, canonical_payload_digest
FROM policy_baselines
WHERE (sqlc.narg(formulae_admission)::text IS NULL
       OR convert_from(canonical_payload, 'UTF8')::jsonb -> 'formulae' ->> 'admission' = sqlc.narg(formulae_admission)::text)
  AND (sqlc.narg(casks_admission)::text IS NULL
       OR convert_from(canonical_payload, 'UTF8')::jsonb -> 'casks' ->> 'admission' = sqlc.narg(casks_admission)::text)
  AND (sqlc.narg(search)::text IS NULL
       OR id::text ILIKE '%' || sqlc.narg(search)::text || '%' ESCAPE '\'
       OR revision::text ILIKE '%' || sqlc.narg(search)::text || '%' ESCAPE '\'
       OR activated_by_owner_user_id::text ILIKE '%' || sqlc.narg(search)::text || '%' ESCAPE '\'
       OR convert_from(canonical_payload, 'UTF8') ILIKE '%' || sqlc.narg(search)::text || '%' ESCAPE '\')
  AND (
      sqlc.narg(after_revision)::bigint IS NULL
      OR (sqlc.arg(sort_key)::text = 'revision' AND sqlc.arg(sort_direction)::text = 'asc'
          AND revision > sqlc.narg(after_revision)::bigint)
      OR (sqlc.arg(sort_key)::text = 'revision' AND sqlc.arg(sort_direction)::text = 'desc'
          AND revision < sqlc.narg(after_revision)::bigint)
      OR (sqlc.arg(sort_key)::text = 'activatedAt' AND sqlc.arg(sort_direction)::text = 'asc'
          AND (activated_at, revision) > (sqlc.arg(after_activated_at), sqlc.narg(after_revision)::bigint))
      OR (sqlc.arg(sort_key)::text = 'activatedAt' AND sqlc.arg(sort_direction)::text = 'desc'
          AND (activated_at, revision) < (sqlc.arg(after_activated_at), sqlc.narg(after_revision)::bigint))
  )
ORDER BY
  CASE WHEN sqlc.arg(sort_key)::text = 'revision' AND sqlc.arg(sort_direction)::text = 'asc' THEN revision END ASC,
  CASE WHEN sqlc.arg(sort_key)::text = 'revision' AND sqlc.arg(sort_direction)::text = 'desc' THEN revision END DESC,
  CASE WHEN sqlc.arg(sort_key)::text = 'activatedAt' AND sqlc.arg(sort_direction)::text = 'asc' THEN activated_at END ASC,
  CASE WHEN sqlc.arg(sort_key)::text = 'activatedAt' AND sqlc.arg(sort_direction)::text = 'desc' THEN activated_at END DESC,
  CASE WHEN sqlc.arg(sort_key)::text = 'activatedAt' AND sqlc.arg(sort_direction)::text = 'asc' THEN revision END ASC,
  CASE WHEN sqlc.arg(sort_key)::text = 'activatedAt' AND sqlc.arg(sort_direction)::text = 'desc' THEN revision END DESC
LIMIT sqlc.arg(page_limit);

-- name: GetPolicyReadBaselineByRevision :one
SELECT id, revision, activated_by_owner_user_id, activated_at, signing_epoch,
       canonical_payload, canonical_payload_digest
FROM policy_baselines
WHERE revision = sqlc.arg(revision);

-- name: GetPolicyReadBaselineImmediatelyBeforeRevision :one
SELECT id, revision, activated_by_owner_user_id, activated_at, signing_epoch,
       canonical_payload, canonical_payload_digest
FROM policy_baselines
WHERE revision < sqlc.arg(revision)
ORDER BY revision DESC
LIMIT 1;

-- name: ListActivePolicyDeviceIDs :many
SELECT id
FROM managed_endpoints
WHERE status = 'active'
ORDER BY id;

-- name: EnsurePolicyDeviceHead :exec
INSERT INTO policy_device_heads (device_id)
VALUES (sqlc.arg(device_id))
ON CONFLICT (device_id) DO NOTHING;

-- name: LockPolicyDeviceHead :one
SELECT highest_effective_revision
FROM policy_device_heads
WHERE device_id = sqlc.arg(device_id)
FOR UPDATE;

-- name: GetCurrentEffectivePolicyBundle :one
SELECT device_id, effective_revision, baseline_revision, signing_epoch, issued_at,
       canonical_payload_digest, authenticated_envelope_digest, transport, transport_digest,
       reader_capability_set_digest, setup_delivery_preissued
FROM policy_effective_bundles
WHERE device_id = sqlc.arg(device_id)
  AND effective_revision = sqlc.arg(effective_revision)
  AND baseline_revision = sqlc.arg(baseline_revision)
  AND signing_epoch = sqlc.arg(signing_epoch)
  AND reader_capability_set_digest = sqlc.arg(reader_capability_set_digest);

-- name: InsertEffectivePolicyBundle :exec
INSERT INTO policy_effective_bundles (
    device_id, effective_revision, baseline_revision, signing_epoch, issued_at,
    canonical_payload_digest, authenticated_envelope_digest, transport, transport_digest,
    reader_capability_set_digest, setup_delivery_preissued
) VALUES (
    sqlc.arg(device_id), sqlc.arg(effective_revision), sqlc.arg(baseline_revision),
    sqlc.arg(signing_epoch), sqlc.arg(issued_at), sqlc.arg(canonical_payload_digest),
    sqlc.arg(authenticated_envelope_digest), sqlc.arg(transport), sqlc.arg(transport_digest),
    sqlc.arg(reader_capability_set_digest), sqlc.arg(setup_delivery_preissued)
);

-- name: AdvancePolicyDeviceHead :execrows
UPDATE policy_device_heads
SET highest_effective_revision = sqlc.arg(effective_revision)
WHERE device_id = sqlc.arg(device_id)
  AND highest_effective_revision = sqlc.arg(expected_effective_revision);

-- name: IsRetiringPolicyKey :one
SELECT EXISTS (SELECT FROM policy_signing_roots WHERE epoch = $1 AND state = 'retiring');

-- name: ListPolicySigningKeyDevices :many
-- Match CountPolicyMacsBySigningEpoch, with one row even when both parts
-- hold the key. Filter on the immutable device id before inspecting policy.
WITH holders AS (
    SELECT mac.id, mac.name, COALESCE(mac.platform, 'unknown')::text AS platform,
      COALESCE(
        (SELECT entitlement.expected_policy_key_epoch FROM policy_bootstrap_entitlements AS entitlement
         WHERE entitlement.device_id = mac.id),
        (SELECT bundle.signing_epoch FROM policy_effective_bundles AS bundle
         WHERE bundle.device_id = mac.id ORDER BY bundle.effective_revision DESC LIMIT 1),
        (SELECT state.active_signing_epoch FROM policy_state AS state WHERE state.singleton)
      ) = sqlc.arg(epoch)::bigint AS agent,
      EXISTS (
        SELECT 1 FROM script_work_devices AS runner
        JOIN policy_signing_roots AS root ON root.epoch = (runner.status->>'keyEpoch')::bigint
        WHERE runner.device_id = mac.id AND root.epoch = sqlc.arg(epoch)::bigint
          AND runner.status->>'keyFingerprint'
            = translate(rtrim(encode(root.public_key_fingerprint, 'base64'), '='), '+/', '-_')
      ) AS runner
    FROM managed_endpoints AS mac
    WHERE mac.status = 'active' AND (sqlc.narg(after_id)::uuid IS NULL OR mac.id > sqlc.narg(after_id)::uuid)
)
SELECT id, name, platform, agent::boolean AS agent_hold, runner::boolean AS runner_hold
FROM holders WHERE agent OR runner
ORDER BY id LIMIT sqlc.arg(page_size)::integer;
