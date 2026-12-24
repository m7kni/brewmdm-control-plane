-- name: InsertPolicyTapTrustTerm :exec
INSERT INTO policy_tap_trust_terms (baseline_revision, tap_identity, git_remote_url)
VALUES (sqlc.arg(baseline_revision), sqlc.arg(tap_identity), sqlc.arg(git_remote_url));

-- name: ListPolicyTapTrustTerms :many
SELECT tap_identity, git_remote_url
FROM policy_tap_trust_terms
WHERE baseline_revision = sqlc.arg(baseline_revision)
ORDER BY tap_identity COLLATE "C";

-- name: InsertTapTrustApplicationReport :execrows
INSERT INTO tap_trust_application_reports (
    device_id, effective_revision, authenticated_envelope_digest, observed_at,
    received_at, state, applied_taps
) VALUES (
    sqlc.arg(device_id), sqlc.arg(effective_revision), sqlc.arg(authenticated_envelope_digest),
    sqlc.arg(observed_at), sqlc.arg(received_at), sqlc.arg(state), sqlc.narg(applied_taps)
)
ON CONFLICT (device_id, effective_revision) DO NOTHING;

-- name: GetTapTrustApplicationReport :one
SELECT device_id, effective_revision, authenticated_envelope_digest, observed_at,
       received_at, state, applied_taps
FROM tap_trust_application_reports
WHERE device_id = sqlc.arg(device_id) AND effective_revision = sqlc.arg(effective_revision);
