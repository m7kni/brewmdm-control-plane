-- name: GetActiveOIDCConnectionForAuthorization :one
SELECT id, issuer, client_id, client_secret_reference, client_secret_version_locator,
       token_endpoint_auth_method, redirect_uri, discovery_document_uri, discovery_document_digest, authorization_endpoint,
       token_endpoint, jwks_uri, jit_enabled, config_revision, config_digest
FROM oidc_connections
WHERE singleton AND state = 'active'
FOR UPDATE;

-- name: GetOIDCConnectionConfiguration :one
SELECT issuer, client_id, client_secret_reference, client_secret_version_locator,
       token_endpoint_auth_method, redirect_uri, discovery_document_uri, discovery_document_digest,
       authorization_endpoint, token_endpoint, jwks_uri, jit_enabled, config_revision, config_digest
FROM oidc_connections
WHERE singleton AND state = 'active';

-- name: CreateOIDCConnection :one
INSERT INTO oidc_connections (
    issuer, client_id, client_secret_reference, client_secret_version_locator,
    token_endpoint_auth_method, redirect_uri, discovery_document_uri, discovery_document_digest, authorization_endpoint,
    token_endpoint, jwks_uri, jit_enabled, config_revision, config_digest,
    created_at, updated_at
) VALUES (
    sqlc.arg(issuer), sqlc.arg(client_id), sqlc.arg(client_secret_reference),
    sqlc.arg(client_secret_version_locator), sqlc.arg(token_endpoint_auth_method),
    sqlc.arg(redirect_uri), sqlc.arg(discovery_document_uri), sqlc.arg(discovery_document_digest),
    sqlc.arg(authorization_endpoint), sqlc.arg(token_endpoint),
    sqlc.arg(jwks_uri), sqlc.arg(jit_enabled), sqlc.arg(config_revision),
    sqlc.arg(config_digest), sqlc.arg(configured_at), sqlc.arg(configured_at)
)
RETURNING id;

-- name: LockOIDCConnectionForConfigRotation :one
SELECT id, issuer, client_id, client_secret_reference, client_secret_version_locator,
       token_endpoint_auth_method, redirect_uri, discovery_document_uri, discovery_document_digest, authorization_endpoint,
       token_endpoint, jwks_uri, jit_enabled, config_revision, config_digest
FROM oidc_connections
WHERE singleton AND state = 'active'
FOR UPDATE;

-- name: RotateOIDCConnectionConfigCAS :execrows
UPDATE oidc_connections
SET issuer = sqlc.arg(issuer),
    client_id = sqlc.arg(client_id),
    client_secret_reference = sqlc.arg(client_secret_reference),
    client_secret_version_locator = sqlc.arg(client_secret_version_locator),
    token_endpoint_auth_method = sqlc.arg(token_endpoint_auth_method),
    redirect_uri = sqlc.arg(redirect_uri),
    discovery_document_uri = sqlc.arg(discovery_document_uri),
    discovery_document_digest = sqlc.arg(discovery_document_digest),
    authorization_endpoint = sqlc.arg(authorization_endpoint),
    token_endpoint = sqlc.arg(token_endpoint),
    jwks_uri = sqlc.arg(jwks_uri),
    jit_enabled = sqlc.arg(jit_enabled),
    config_revision = sqlc.arg(next_config_revision),
    config_digest = sqlc.arg(next_config_digest),
    updated_at = sqlc.arg(configured_at)
WHERE id = sqlc.arg(id)
  AND state = 'active'
  -- A startup-bound connection changes only through the deployment
  -- preflight/apply procedure (#1666), never through this Owner route.
  AND trust_digest IS NULL
  AND config_revision = sqlc.arg(expected_config_revision)
  AND config_digest = sqlc.arg(expected_config_digest);

-- name: InsertOIDCAuthorizationAttempt :one
INSERT INTO oidc_authorization_attempts (
    connection_id, connection_config_revision, connection_config_digest, state_digest,
    browser_correlation_digest,
    nonce_nonce, nonce_ciphertext, nonce_tag,
    code_verifier_nonce, code_verifier_ciphertext, code_verifier_tag,
    expires_at
) VALUES (
    sqlc.arg(connection_id), sqlc.arg(connection_config_revision),
    sqlc.arg(connection_config_digest), sqlc.arg(state_digest),
    sqlc.arg(browser_correlation_digest),
    sqlc.arg(nonce_nonce), sqlc.arg(nonce_ciphertext), sqlc.arg(nonce_tag),
    sqlc.arg(code_verifier_nonce), sqlc.arg(code_verifier_ciphertext), sqlc.arg(code_verifier_tag),
    sqlc.arg(expires_at)
)
RETURNING id;

-- name: GetOIDCAuthorizationAttemptForCompletion :one
SELECT attempt.id, attempt.connection_id, attempt.connection_config_revision,
       attempt.connection_config_digest, attempt.browser_correlation_digest,
       attempt.nonce_nonce,
       attempt.nonce_ciphertext, attempt.nonce_tag,
       attempt.code_verifier_nonce, attempt.code_verifier_ciphertext,
       attempt.code_verifier_tag, connection.issuer, connection.client_id,
       connection.client_secret_reference, connection.client_secret_version_locator,
       connection.token_endpoint_auth_method, connection.redirect_uri,
       connection.discovery_document_uri, connection.discovery_document_digest,
       connection.authorization_endpoint, connection.token_endpoint,
       connection.jwks_uri, connection.jit_enabled,
       connection.config_revision, connection.config_digest
FROM oidc_authorization_attempts AS attempt
JOIN oidc_connections AS connection ON connection.id = attempt.connection_id
WHERE attempt.state_digest = sqlc.arg(state_digest)
  AND attempt.consumed_at IS NULL
  AND attempt.step_up_outcome IS NULL
  AND attempt.expires_at > sqlc.arg(now)
  AND connection.state = 'active'
  AND connection.config_revision = attempt.connection_config_revision
  AND connection.config_digest = attempt.connection_config_digest
FOR UPDATE OF attempt;

-- name: ConsumeOIDCAuthorizationAttempt :execrows
UPDATE oidc_authorization_attempts
SET consumed_at = sqlc.arg(consumed_at)
WHERE id = sqlc.arg(id) AND consumed_at IS NULL;
