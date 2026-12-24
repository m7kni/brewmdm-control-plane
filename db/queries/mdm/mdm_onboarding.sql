-- Public recorded metadata only: no custody, coordinates, CSR or row locks.
-- All fields, cardinalities and the observation clock share one snapshot.
-- name: ReadMDMPushOnboardingStatus :many
WITH observation AS MATERIALIZED (
    SELECT clock_timestamp()::timestamptz AS read_at
), current_metadata AS MATERIALIZED (
    SELECT push_topic, expires_at, account_hint
    FROM mdm_instance_credentials
    WHERE credential_kind = 'push-certificate'
)
SELECT observation.read_at,
       (SELECT count(*) FROM current_metadata)::bigint AS current_count,
       (SELECT count(*) FROM mdm_push_onboarding_sessions WHERE singleton = true)::bigint AS pending_count,
       current_metadata.push_topic, current_metadata.expires_at, current_metadata.account_hint
FROM observation
LEFT JOIN current_metadata ON true;

-- name: GetMDMPushOnboardingSession :one
SELECT onboarding_id, idempotency_digest, key_secret_reference,
       key_secret_version_locator, csr_der, csr_digest, created_at
FROM mdm_push_onboarding_sessions
WHERE singleton = true
FOR UPDATE;

-- name: CreateMDMPushOnboardingSession :one
INSERT INTO mdm_push_onboarding_sessions (
    singleton, onboarding_id, idempotency_digest, key_secret_reference,
    key_secret_version_locator, csr_der, csr_digest, created_at
) VALUES (true, sqlc.arg(onboarding_id), sqlc.arg(idempotency_digest),
          sqlc.arg(key_secret_reference), sqlc.arg(key_secret_version_locator),
          sqlc.arg(csr_der), sqlc.arg(csr_digest), sqlc.arg(created_at))
ON CONFLICT (singleton) DO NOTHING
RETURNING onboarding_id, idempotency_digest, key_secret_reference,
          key_secret_version_locator, csr_der, csr_digest, created_at;

-- name: LockMDMPushCredentialForOnboarding :one
SELECT secret_reference, secret_version_locator, push_topic, expires_at, account_hint
FROM mdm_instance_credentials
WHERE credential_kind = 'push-certificate'
FOR UPDATE;

-- The caller holds both this row and, when present, the credential row.
-- It compares the existing topic before secret storage, then invokes the
-- existing UpsertMDMInstanceCredential query and deletes this session.
-- name: DeleteMDMPushOnboardingSession :execrows
DELETE FROM mdm_push_onboarding_sessions
WHERE singleton = true AND onboarding_id = sqlc.arg(onboarding_id);
