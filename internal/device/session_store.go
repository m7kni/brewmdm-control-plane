// Package device owns the direct PostgreSQL authority adapter until root wires
// the device sqlc domain. It never returns the bearer token or raw proof data.
package device

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/devicedb"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

var (
	ErrSessionUnavailable = errors.New("device session is unavailable")
	ErrSessionRetriable   = errors.New("device session operation must retry")
)

type Session struct {
	ID                 string
	DeviceID           string
	KeyID              string
	ReaderCapabilities []string
	LastSeenAt         time.Time
	IdleExpiresAt      time.Time
	AbsoluteExpiry     time.Time
}

// ResolveActiveSession revalidates the exact device/key hierarchy at use time
// under PostgreSQL time. Its caller owns transaction lifecycle and context
// establishment; no tenant input is accepted here. It locks endpoint, key,
// then session after the nonlocking token lookup so every device authority
// writer acquires the shared hierarchy in the same order.
func ResolveActiveSession(ctx context.Context, tx pgx.Tx, tokenDigest endpoint.SessionTokenDigest) (Session, error) {
	locked, err := deviceauthority.ResolveActiveSession(ctx, tx, tokenDigest)
	if err != nil {
		return Session{}, classifySessionStoreError(err)
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return Session{}, classifySessionStoreError(err)
	}
	id, err := parseCanonicalUUID(locked.ID)
	if err != nil {
		return Session{}, ErrSessionUnavailable
	}
	var lastSeenAt time.Time
	var readerCapabilities []string
	if err := tx.QueryRow(ctx, `SELECT last_seen_at, reader_capabilities FROM device_sessions WHERE id = $1`, id).Scan(&lastSeenAt, &readerCapabilities); err != nil {
		return Session{}, classifySessionStoreError(err)
	}
	idleExpiresAt := locked.IdleExpiresAt
	cadence := time.Duration(deviceauthv2.DeviceAuthenticationV2DeviceSessionIdleTouchIntervalSeconds) * time.Second
	if !lastSeenAt.Add(cadence).After(now) {
		lastSeenAt = now
		idleExpiresAt = now.Add(time.Duration(deviceauthv2.DeviceAuthenticationV2DeviceSessionIdleLifetimeSeconds) * time.Second)
		if idleExpiresAt.After(locked.AbsoluteExpiry) {
			idleExpiresAt = locked.AbsoluteExpiry
		}
		touched, err := devicedb.New(tx).TouchActiveDeviceSession(ctx, devicedb.TouchActiveDeviceSessionParams{LastSeenAt: pgconv.Timestamptz(lastSeenAt.UTC()), IdleExpiresAt: pgconv.Timestamptz(idleExpiresAt.UTC()), ID: pgconv.UUID(id)})
		if err != nil || !touched.LastSeenAt.Valid || !touched.IdleExpiresAt.Valid || !touched.AbsoluteExpiresAt.Valid {
			return Session{}, classifySessionStoreError(err)
		}
		lastSeenAt = touched.LastSeenAt.Time
		idleExpiresAt = touched.IdleExpiresAt.Time
	}
	return Session{
		ID: locked.ID, DeviceID: locked.DeviceID, KeyID: locked.KeyID,
		LastSeenAt: lastSeenAt.UTC(), IdleExpiresAt: idleExpiresAt.UTC(), AbsoluteExpiry: locked.AbsoluteExpiry,
		ReaderCapabilities: append([]string(nil), readerCapabilities...),
	}, nil
}

func classifySessionStoreError(err error) error {
	if errors.Is(err, deviceauthority.ErrRetriable) {
		return ErrSessionRetriable
	}
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) && (postgresError.Code == "40001" || postgresError.Code == "40P01") {
		return ErrSessionRetriable
	}
	return ErrSessionUnavailable
}
