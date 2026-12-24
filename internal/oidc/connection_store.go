package oidc

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/oidcdb"
)

// ConnectionConfigStore is the sole writer of OIDC connection authority. It
// derives revisions and digests itself; callers never supply either value as
// authority.
type ConnectionConfigStore struct{ pool *pgxpool.Pool }

func NewConnectionConfigStore(pool *pgxpool.Pool) *ConnectionConfigStore {
	return &ConnectionConfigStore{pool: pool}
}

// Get returns the active secret-safe configuration snapshot for the Owner UI.
// Callers should expose only whether a secret reference is configured, never
// either custody coordinate itself.
func (store *ConnectionConfigStore) Get(ctx context.Context) (Connection, error) {
	if store == nil || store.pool == nil {
		return Connection{}, ErrConfiguration
	}
	row, err := oidcdb.New(store.pool).GetOIDCConnectionConfiguration(ctx)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Connection{}, ErrNotConfigured
		}
		return Connection{}, ErrConfiguration
	}
	method, ok := parseTokenEndpointAuthMethod(row.TokenEndpointAuthMethod)
	if !ok || len(row.DiscoveryDocumentDigest) != sha256.Size || len(row.ConfigDigest) != sha256.Size {
		return Connection{}, ErrConfiguration
	}
	connection := Connection{
		Issuer: row.Issuer, ClientID: row.ClientID,
		ClientSecretReference: row.ClientSecretReference, ClientSecretVersionLocator: row.ClientSecretVersionLocator,
		RedirectURI: row.RedirectUri, DiscoveryDocumentURI: row.DiscoveryDocumentUri,
		AuthorizationEndpoint: row.AuthorizationEndpoint, TokenEndpoint: row.TokenEndpoint,
		TokenEndpointAuthMethod: method, JWKSURI: row.JwksUri, JITEnabled: row.JitEnabled,
		ConfigRevision: row.ConfigRevision,
	}
	copy(connection.DiscoveryDocumentDigest[:], row.DiscoveryDocumentDigest)
	copy(connection.ConfigDigest[:], row.ConfigDigest)
	if !validPersistedConnectionConfig(connection) {
		return Connection{}, ErrConfiguration
	}
	return connection, nil
}

// Create persists the first connection at revision one using PostgreSQL time.
// Candidate revision and digest values are ignored and recomputed.
func (store *ConnectionConfigStore) Create(ctx context.Context, candidate Connection) (Connection, error) {
	if store == nil || store.pool == nil {
		return Connection{}, ErrConfiguration
	}
	next, err := connectionAtRevision(candidate, 1)
	if err != nil {
		return Connection{}, err
	}
	err = storepkg.WithTx(ctx, store.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		configuredAt, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		method, ok := next.TokenEndpointAuthMethod.databaseValue()
		if !ok {
			return ErrConfiguration
		}
		id, err := oidcdb.New(tx).CreateOIDCConnection(ctx, oidcdb.CreateOIDCConnectionParams{
			Issuer: next.Issuer, ClientID: next.ClientID,
			ClientSecretReference:      next.ClientSecretReference,
			ClientSecretVersionLocator: next.ClientSecretVersionLocator,
			TokenEndpointAuthMethod:    method, RedirectUri: next.RedirectURI,
			DiscoveryDocumentUri: next.DiscoveryDocumentURI, DiscoveryDocumentDigest: next.DiscoveryDocumentDigest[:],
			AuthorizationEndpoint: next.AuthorizationEndpoint, TokenEndpoint: next.TokenEndpoint,
			JwksUri: next.JWKSURI, JitEnabled: next.JITEnabled,
			ConfigRevision: next.ConfigRevision, ConfigDigest: next.ConfigDigest[:],
			ConfiguredAt: pgtype.Timestamptz{Time: configuredAt, Valid: true},
		})
		if err != nil || !id.Valid {
			return ErrConfiguration
		}
		return nil
	})
	if err != nil {
		return Connection{}, err
	}
	return next, nil
}

// Rotate locks the active connection, validates its persisted digest, and
// advances exactly one revision with a compare-and-swap update. Candidate
// revision and digest values are ignored and recomputed.
func (store *ConnectionConfigStore) Rotate(ctx context.Context, expectedRevision int64, candidate Connection) (Connection, error) {
	if store == nil || store.pool == nil || expectedRevision < 1 {
		return Connection{}, ErrConfiguration
	}
	var next Connection
	err := storepkg.WithTx(ctx, store.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		row, err := oidcdb.New(tx).LockOIDCConnectionForConfigRotation(ctx)
		if err != nil || !row.ID.Valid || row.ConfigRevision != expectedRevision {
			return ErrConfiguration
		}
		current, err := connectionFromRotationRow(row)
		if err != nil {
			return err
		}
		if sameConnectionAuthority(current, candidate) {
			return ErrConfiguration
		}
		next, err = connectionAtRevision(candidate, current.ConfigRevision+1)
		if err != nil || subtle.ConstantTimeCompare(current.ConfigDigest[:], next.ConfigDigest[:]) == 1 {
			return ErrConfiguration
		}
		configuredAt, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		method, ok := next.TokenEndpointAuthMethod.databaseValue()
		if !ok {
			return ErrConfiguration
		}
		updated, err := oidcdb.New(tx).RotateOIDCConnectionConfigCAS(ctx, oidcdb.RotateOIDCConnectionConfigCASParams{
			Issuer: next.Issuer, ClientID: next.ClientID,
			ClientSecretReference:      next.ClientSecretReference,
			ClientSecretVersionLocator: next.ClientSecretVersionLocator,
			TokenEndpointAuthMethod:    method, RedirectUri: next.RedirectURI,
			DiscoveryDocumentUri: next.DiscoveryDocumentURI, DiscoveryDocumentDigest: next.DiscoveryDocumentDigest[:],
			AuthorizationEndpoint: next.AuthorizationEndpoint, TokenEndpoint: next.TokenEndpoint,
			JwksUri: next.JWKSURI, JitEnabled: next.JITEnabled,
			NextConfigRevision: next.ConfigRevision, NextConfigDigest: next.ConfigDigest[:],
			ConfiguredAt: pgtype.Timestamptz{Time: configuredAt, Valid: true}, ID: row.ID,
			ExpectedConfigRevision: current.ConfigRevision, ExpectedConfigDigest: current.ConfigDigest[:],
		})
		if err != nil || updated != 1 {
			return ErrConfiguration
		}
		return nil
	})
	if err != nil {
		return Connection{}, err
	}
	return next, nil
}

func connectionAtRevision(candidate Connection, revision int64) (Connection, error) {
	if revision < 1 {
		return Connection{}, ErrConfiguration
	}
	candidate.ConfigRevision = revision
	candidate.ConfigDigest = [sha256.Size]byte{}
	digest, err := connectionConfigDigest(candidate)
	if err != nil {
		return Connection{}, ErrConfiguration
	}
	candidate.ConfigDigest = digest
	return candidate, nil
}

func connectionFromRotationRow(row oidcdb.LockOIDCConnectionForConfigRotationRow) (Connection, error) {
	method, ok := parseTokenEndpointAuthMethod(row.TokenEndpointAuthMethod)
	if !ok || len(row.ConfigDigest) != sha256.Size {
		return Connection{}, ErrConfiguration
	}
	connection := Connection{
		Issuer: row.Issuer, ClientID: row.ClientID,
		ClientSecretReference:      row.ClientSecretReference,
		ClientSecretVersionLocator: row.ClientSecretVersionLocator,
		TokenEndpointAuthMethod:    method, RedirectURI: row.RedirectUri,
		DiscoveryDocumentURI:  row.DiscoveryDocumentUri,
		AuthorizationEndpoint: row.AuthorizationEndpoint, TokenEndpoint: row.TokenEndpoint,
		JWKSURI: row.JwksUri, JITEnabled: row.JitEnabled, ConfigRevision: row.ConfigRevision,
	}
	if len(row.DiscoveryDocumentDigest) != sha256.Size {
		return Connection{}, ErrConfiguration
	}
	copy(connection.DiscoveryDocumentDigest[:], row.DiscoveryDocumentDigest)
	copy(connection.ConfigDigest[:], row.ConfigDigest)
	if !validPersistedConnectionConfig(connection) {
		return Connection{}, ErrConfiguration
	}
	return connection, nil
}

func sameConnectionAuthority(left, right Connection) bool {
	return left.Issuer == right.Issuer && left.ClientID == right.ClientID &&
		left.ClientSecretReference == right.ClientSecretReference &&
		left.ClientSecretVersionLocator == right.ClientSecretVersionLocator &&
		left.RedirectURI == right.RedirectURI &&
		left.DiscoveryDocumentURI == right.DiscoveryDocumentURI &&
		subtle.ConstantTimeCompare(left.DiscoveryDocumentDigest[:], right.DiscoveryDocumentDigest[:]) == 1 &&
		left.AuthorizationEndpoint == right.AuthorizationEndpoint &&
		left.TokenEndpoint == right.TokenEndpoint &&
		left.TokenEndpointAuthMethod == right.TokenEndpointAuthMethod &&
		left.JWKSURI == right.JWKSURI && left.JITEnabled == right.JITEnabled
}

func insertAuthorizationAttempt(
	ctx context.Context,
	tx pgx.Tx,
	connectionID pgtype.UUID,
	connection Connection,
	stateDigest [sha256.Size]byte,
	browserCorrelationDigest [sha256.Size]byte,
	nonce sealedAttemptSecret,
	verifier sealedAttemptSecret,
	expiresAt time.Time,
	emergencyGeneration, stepUpProofGeneration *int64,
	stepUpSessionID uuid.UUID,
) (pgtype.UUID, error) {
	if tx == nil || !connectionID.Valid || !validPersistedConnectionConfig(connection) || expiresAt.IsZero() {
		return pgtype.UUID{}, ErrUnavailable
	}
	var attemptID, stepUpSession pgtype.UUID
	if stepUpSessionID != uuid.Nil {
		stepUpSession = pgtype.UUID{Bytes: stepUpSessionID, Valid: true}
	}
	err := tx.QueryRow(ctx, `
	INSERT INTO oidc_authorization_attempts (
	    connection_id, connection_config_revision, connection_config_digest,
	    state_digest, browser_correlation_digest,
	    nonce_nonce, nonce_ciphertext, nonce_tag,
	    code_verifier_nonce, code_verifier_ciphertext, code_verifier_tag, expires_at, emergency_generation,
	    step_up_proof_generation, step_up_session_id
	) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
	RETURNING id`, connectionID, connection.ConfigRevision, connection.ConfigDigest[:], stateDigest[:], browserCorrelationDigest[:],
		nonce.Nonce, nonce.Ciphertext, nonce.Tag,
		verifier.Nonce, verifier.Ciphertext, verifier.Tag, expiresAt.UTC(), emergencyGeneration, stepUpProofGeneration, stepUpSession).Scan(&attemptID)
	if err != nil || !attemptID.Valid {
		return pgtype.UUID{}, ErrUnavailable
	}
	return attemptID, nil
}

func loadAuthorizationAttemptBinding(ctx context.Context, tx pgx.Tx, attemptID pgtype.UUID) (connectionConfigBinding, error) {
	if tx == nil || !attemptID.Valid {
		return connectionConfigBinding{}, ErrUnavailable
	}
	var binding connectionConfigBinding
	var digest []byte
	if err := tx.QueryRow(ctx, `
SELECT connection_config_revision, connection_config_digest
FROM oidc_authorization_attempts
WHERE id = $1
FOR UPDATE`, attemptID).Scan(&binding.revision, &digest); err != nil || binding.revision < 1 || len(digest) != sha256.Size {
		return connectionConfigBinding{}, ErrUnavailable
	}
	copy(binding.digest[:], digest)
	return binding, nil
}

func sameConnectionConfigBinding(connection Connection, binding connectionConfigBinding) bool {
	return validPersistedConnectionConfig(connection) && connection.ConfigRevision == binding.revision &&
		subtle.ConstantTimeCompare(connection.ConfigDigest[:], binding.digest[:]) == 1
}

func sameConnectionConfig(left, right Connection) bool {
	return validPersistedConnectionConfig(left) && validPersistedConnectionConfig(right) &&
		left.ConfigRevision == right.ConfigRevision &&
		subtle.ConstantTimeCompare(left.ConfigDigest[:], right.ConfigDigest[:]) == 1
}

// lockCurrentConnectionConfig is always the first authority lock in final
// login. Identity and user locks are acquired only after this row is held.
func lockCurrentConnectionConfig(ctx context.Context, tx pgx.Tx, connectionID uuid.UUID) (Connection, error) {
	if tx == nil || connectionID == uuid.Nil {
		return Connection{}, ErrUnavailable
	}
	var connection Connection
	var persistedMethod string
	var discoveryDigest, configDigest []byte
	err := tx.QueryRow(ctx, `
SELECT issuer, client_id, client_secret_reference, client_secret_version_locator,
       redirect_uri, discovery_document_uri, discovery_document_digest,
       authorization_endpoint, token_endpoint,
       token_endpoint_auth_method, jwks_uri, jit_enabled,
       config_revision, config_digest
FROM oidc_connections
WHERE id = $1 AND state = 'active'
FOR UPDATE`, connectionID).Scan(
		&connection.Issuer, &connection.ClientID, &connection.ClientSecretReference,
		&connection.ClientSecretVersionLocator, &connection.RedirectURI,
		&connection.DiscoveryDocumentURI, &discoveryDigest,
		&connection.AuthorizationEndpoint, &connection.TokenEndpoint,
		&persistedMethod, &connection.JWKSURI, &connection.JITEnabled,
		&connection.ConfigRevision, &configDigest,
	)
	if err != nil || len(discoveryDigest) != sha256.Size || len(configDigest) != sha256.Size {
		return Connection{}, ErrUnavailable
	}
	copy(connection.DiscoveryDocumentDigest[:], discoveryDigest)
	method, ok := parseTokenEndpointAuthMethod(persistedMethod)
	if !ok {
		return Connection{}, ErrUnavailable
	}
	connection.TokenEndpointAuthMethod = method
	copy(connection.ConfigDigest[:], configDigest)
	if !validPersistedConnectionConfig(connection) {
		return Connection{}, ErrUnavailable
	}
	return connection, nil
}
