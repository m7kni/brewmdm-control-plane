// Package deviceauthority resolves device-session authority.
package deviceauthority

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/devicedb"
)

var (
	ErrUnknownToken = errors.New("device session authority token is unknown")
	ErrUnauthorized = errors.New("device session authority is unauthorized")
	ErrUnavailable  = errors.New("device session authority is unavailable")
	ErrRetriable    = errors.New("device session authority operation must retry")
)

// Session is the locked authority hierarchy. It never includes the bearer token.
type Session struct {
	ID             string
	DeviceID       string
	KeyID          string
	IdleExpiresAt  time.Time
	AbsoluteExpiry time.Time
}

// ReadActiveDeviceID checks device-session authority without taking locks or
// extending expiry. Read-only consumers pass their own transaction snapshot.
func ReadActiveDeviceID(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, digest endpoint.SessionTokenDigest) (uuid.UUID, error) {
	if ctx == nil || q == nil || len(digest) != sha256.Size {
		return uuid.Nil, ErrUnavailable
	}
	var id uuid.UUID
	err := q.QueryRow(ctx, `
		SELECT endpoint_record.id
		FROM device_sessions AS session_record
		JOIN managed_endpoints AS endpoint_record
		  ON endpoint_record.id = session_record.device_id
		JOIN device_keys AS key_record
		  ON key_record.id = session_record.key_id
		 AND key_record.device_id = session_record.device_id
		JOIN brewmdm_instance_identity AS instance_record
		  ON instance_record.singleton
		WHERE session_record.token_digest = $1
		  AND session_record.status = 'active'
		  AND endpoint_record.status = 'active'
		  AND key_record.status = 'active'
		  AND session_record.idle_expires_at > clock_timestamp()
		  AND session_record.absolute_expires_at > clock_timestamp()`, digest).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrUnauthorized
	}
	if err != nil {
		return uuid.Nil, ErrUnavailable
	}
	return id, nil
}

// ResolveActiveSession resolves a session token without locking, then locks its
// endpoint, key, and session in that order. The final session lookup binds the
// candidate identity and token digest again while all three rows are locked.
func ResolveActiveSession(ctx context.Context, tx pgx.Tx, tokenDigest endpoint.SessionTokenDigest) (Session, error) {
	if ctx == nil || tx == nil || len(tokenDigest) == 0 {
		return Session{}, ErrUnavailable
	}
	queries := devicedb.New(tx)
	candidate, err := queries.FindActiveDeviceSession(ctx, tokenDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		var known bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM device_sessions WHERE token_digest = $1)`, tokenDigest).Scan(&known); err != nil {
			return Session{}, classifyError(err)
		}
		if known {
			return Session{}, ErrUnauthorized
		}
		return Session{}, errors.Join(ErrUnknownToken, ErrUnauthorized)
	}
	if err != nil || !candidate.ID.Valid || !candidate.DeviceID.Valid || !candidate.KeyID.Valid {
		return Session{}, classifyError(err)
	}
	if lockedDevice, err := queries.LockActiveDeviceForSession(ctx, candidate.DeviceID); err != nil || !lockedDevice.Valid {
		return Session{}, classifyLookupError(err)
	}
	if lockedKey, err := queries.LockActiveDeviceKeyForSession(ctx, devicedb.LockActiveDeviceKeyForSessionParams{KeyID: candidate.KeyID, DeviceID: candidate.DeviceID}); err != nil || !lockedKey.Valid {
		return Session{}, classifyLookupError(err)
	}
	var locked struct {
		id, deviceID, keyID           uuid.UUID
		idleExpiresAt, absoluteExpiry time.Time
	}
	err = tx.QueryRow(ctx, `SELECT id, device_id, key_id, idle_expires_at, absolute_expires_at
		FROM device_sessions
		WHERE id = $1 AND device_id = $2 AND key_id = $3 AND token_digest = $4 AND status = 'active'
		FOR UPDATE`, uuid.UUID(candidate.ID.Bytes), uuid.UUID(candidate.DeviceID.Bytes), uuid.UUID(candidate.KeyID.Bytes), tokenDigest).Scan(
		&locked.id, &locked.deviceID, &locked.keyID, &locked.idleExpiresAt, &locked.absoluteExpiry,
	)
	if err != nil || locked.id == uuid.Nil || locked.deviceID == uuid.Nil || locked.keyID == uuid.Nil {
		return Session{}, classifyLookupError(err)
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return Session{}, classifyError(err)
	}
	if !locked.idleExpiresAt.After(now) || !locked.absoluteExpiry.After(now) {
		return Session{}, ErrUnauthorized
	}
	return Session{
		ID: locked.id.String(), DeviceID: locked.deviceID.String(), KeyID: locked.keyID.String(),
		IdleExpiresAt: locked.idleExpiresAt.UTC(), AbsoluteExpiry: locked.absoluteExpiry.UTC(),
	}, nil
}

// LockSession locks an already-resolved session hierarchy in the same endpoint,
// key, then session order. Enrollment code uses it after it has bound the three
// immutable identifiers before a session token is available to that caller.
func LockSession(ctx context.Context, tx pgx.Tx, sessionID, deviceID, keyID uuid.UUID) (Session, error) {
	if ctx == nil || tx == nil || sessionID == uuid.Nil || deviceID == uuid.Nil || keyID == uuid.Nil {
		return Session{}, ErrUnauthorized
	}
	var lockedEndpoint uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM managed_endpoints WHERE id = $1 AND status = 'active' FOR UPDATE`, deviceID).Scan(&lockedEndpoint); err != nil || lockedEndpoint != deviceID {
		return Session{}, classifyLookupError(err)
	}
	var lockedKey uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM device_keys WHERE id = $1 AND device_id = $2 AND status = 'active' FOR UPDATE`, keyID, deviceID).Scan(&lockedKey); err != nil || lockedKey != keyID {
		return Session{}, classifyLookupError(err)
	}
	var locked Session
	err := tx.QueryRow(ctx, `SELECT id::text, device_id::text, key_id::text, idle_expires_at, absolute_expires_at
		FROM device_sessions
		WHERE id = $1 AND device_id = $2 AND key_id = $3 AND status = 'active'
		FOR UPDATE`, sessionID, deviceID, keyID).Scan(
		&locked.ID, &locked.DeviceID, &locked.KeyID, &locked.IdleExpiresAt, &locked.AbsoluteExpiry,
	)
	if err != nil {
		return Session{}, classifyLookupError(err)
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return Session{}, classifyError(err)
	}
	if !locked.IdleExpiresAt.After(now) || !locked.AbsoluteExpiry.After(now) {
		return Session{}, ErrUnauthorized
	}
	locked.IdleExpiresAt = locked.IdleExpiresAt.UTC()
	locked.AbsoluteExpiry = locked.AbsoluteExpiry.UTC()
	return locked, nil
}

func classifyError(err error) error {
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) && (postgresError.Code == "40001" || postgresError.Code == "40P01") {
		return errors.Join(ErrRetriable, err)
	}
	return store.QueryFailure(err, ErrUnavailable)
}

func classifyLookupError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUnauthorized
	}
	return classifyError(err)
}
