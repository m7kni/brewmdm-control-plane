// Package runtimesurfacestatus projects the explicit agent runtime-surface state.
package runtimesurfacestatus

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	contract "github.com/m7kni/brewmdm-protocol/go/runtimesurfacestatus"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrInvalidInput = errors.New("runtime surface status input is invalid")
	ErrUnauthorized = errors.New("runtime surface status authority is unavailable")
	ErrConflict     = errors.New("runtime surface status conflicts")
	ErrUnavailable  = errors.New("runtime surface status service is unavailable")
)

type Current struct {
	State      string
	ReportedAt time.Time
	UpdatedAt  time.Time
}

type Result struct {
	Status  string
	Current Current
}

type Service struct {
	pool *pgxpool.Pool
	now  func() time.Time
}

func NewService(pool *pgxpool.Pool) *Service { return &Service{pool: pool, now: time.Now} }

func (s *Service) Report(ctx context.Context, token endpoint.SessionTokenDigest, raw []byte) (Result, error) {
	if s == nil || s.pool == nil || ctx == nil || len(token) != sha256.Size {
		return Result{}, ErrUnavailable
	}
	document, err := contract.DecodeStatusV1(raw)
	if err != nil {
		return Result{}, ErrInvalidInput
	}
	const maximumInt64 = uint64(1<<63 - 1)
	if document.ReportedAtUnixMilliseconds > maximumInt64 {
		return Result{}, ErrInvalidInput
	}
	now := s.now().UTC()
	if document.ReportedAtUnixMilliseconds > uint64(now.Add(time.Duration(contract.RuntimeSurfaceStatusMaximumFutureSkewMillisecondsV1)*time.Millisecond).UnixMilli()) {
		return Result{}, ErrInvalidInput
	}
	reportedAt := time.UnixMilli(int64(document.ReportedAtUnixMilliseconds)).UTC()
	var result Result
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		authority, err := deviceauthority.ResolveActiveSession(ctx, tx, token)
		if errors.Is(err, deviceauthority.ErrUnauthorized) {
			return ErrUnauthorized
		}
		if err != nil {
			return ErrUnavailable
		}
		deviceID, err := canonicalid.Read(authority.DeviceID)
		if err != nil {
			return ErrUnavailable
		}
		var current Current
		err = tx.QueryRow(ctx, `SELECT state, reported_at, updated_at FROM device_runtime_surface_status WHERE device_id = $1 FOR UPDATE`, deviceID).Scan(&current.State, &current.ReportedAt, &current.UpdatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			if err = tx.QueryRow(ctx, `INSERT INTO device_runtime_surface_status (device_id, state, reported_at, updated_at) VALUES ($1, $2, $3, clock_timestamp()) RETURNING state, reported_at, updated_at`, deviceID, document.State, reportedAt).Scan(&current.State, &current.ReportedAt, &current.UpdatedAt); err != nil {
				return ErrUnavailable
			}
			result = Result{Status: "committed", Current: canonical(current)}
			return nil
		}
		if err != nil {
			return ErrUnavailable
		}
		if current.ReportedAt.Equal(reportedAt) {
			if current.State != string(document.State) {
				return ErrConflict
			}
			result = Result{Status: "replayed", Current: canonical(current)}
			return nil
		}
		if !current.ReportedAt.Before(reportedAt) {
			result = Result{Status: "ignored", Current: canonical(current)}
			return nil
		}
		if err = tx.QueryRow(ctx, `UPDATE device_runtime_surface_status SET state = $2, reported_at = $3, updated_at = clock_timestamp() WHERE device_id = $1 RETURNING state, reported_at, updated_at`, deviceID, document.State, reportedAt).Scan(&current.State, &current.ReportedAt, &current.UpdatedAt); err != nil {
			return ErrUnavailable
		}
		result = Result{Status: "committed", Current: canonical(current)}
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	return result, nil
}

func canonical(value Current) Current {
	value.ReportedAt = value.ReportedAt.UTC()
	value.UpdatedAt = value.UpdatedAt.UTC()
	return value
}
