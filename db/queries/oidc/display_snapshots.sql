-- name: ReplaceOIDCDisplaySnapshot :execrows
INSERT INTO oidc_display_snapshots (oidc_identity_id, user_id, nonce, ciphertext, tag)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (oidc_identity_id) DO UPDATE
SET nonce = EXCLUDED.nonce,
    ciphertext = EXCLUDED.ciphertext,
    tag = EXCLUDED.tag,
    recorded_at = EXCLUDED.recorded_at
WHERE oidc_display_snapshots.user_id = EXCLUDED.user_id;
