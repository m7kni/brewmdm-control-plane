package commandanalytics

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// FleetDevice is a bounded per-device rollup across all retained windows.
type FleetDevice struct {
	DeviceID  string
	Truncated bool
	Counters  []Counter
}

// UserOriginAvailability is deliberately distinct from BrewMDM-owned telemetry.
type UserOriginAvailability struct {
	Status           UserOriginStatus
	StatusAcceptedAt *time.Time
	WindowAcceptedAt *time.Time
	Window           *Window
}

func (s *Store) UserOrigin(ctx context.Context, device string) (UserOriginAvailability, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return UserOriginAvailability{}, ErrInvalidInput
	}
	id, err := canonicalid.Read(device)
	if err != nil {
		return UserOriginAvailability{}, ErrInvalidInput
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return UserOriginAvailability{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if actor, ok := auth.AdmittedAgent(ctx); ok {
		if err := auth.RequireAgentGrant(ctx, tx, actor, authz.CommandsRead, false); err != nil {
			return UserOriginAvailability{}, err
		}
	}
	result, err := s.userOriginTx(ctx, tx, id)
	if err != nil {
		return UserOriginAvailability{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return UserOriginAvailability{}, err
	}
	return result, nil
}

func (s *Store) userOriginTx(ctx context.Context, tx pgx.Tx, id uuid.UUID) (UserOriginAvailability, error) {
	var enabled bool
	if err := tx.QueryRow(ctx, `SELECT enabled FROM command_analytics_user_origin_control WHERE singleton FOR SHARE`).Scan(&enabled); err != nil {
		return UserOriginAvailability{}, err
	}
	if !enabled {
		return UserOriginAvailability{Status: UserOriginOwnerDisabled}, nil
	}
	var status string
	var statusAt time.Time
	err := tx.QueryRow(ctx, `SELECT status, accepted_at FROM command_analytics_user_origin_statuses WHERE device_id=$1 AND accepted_at >= clock_timestamp() - $2::interval`, id, UserOriginFreshness.String()).Scan(&status, &statusAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return UserOriginAvailability{Status: UserOriginHandoffUnavailable}, nil
		}
		return UserOriginAvailability{}, err
	}
	result := UserOriginAvailability{Status: UserOriginStatus(status), StatusAcceptedAt: ptrTime(statusAt.UTC())}
	if !validUserOriginStatus(result.Status) {
		return UserOriginAvailability{}, ErrInvalidInput
	}
	if result.Status != UserOriginAvailable {
		return result, nil
	}
	var window Window
	var acceptedAt time.Time
	err = tx.QueryRow(ctx, `SELECT window_started_at, window_ended_at, truncated, accepted_at FROM command_analytics_user_origin_windows WHERE device_id=$1 AND accepted_at >= clock_timestamp() - $2::interval ORDER BY accepted_at DESC LIMIT 1 FOR SHARE`, id, UserOriginFreshness.String()).Scan(&window.StartedAt, &window.EndedAt, &window.Truncated, &acceptedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			result.Status = UserOriginNoCurrentWindow
			return result, nil
		}
		return UserOriginAvailability{}, err
	}
	if s.userOriginWindowRead != nil {
		s.userOriginWindowRead()
	}
	rows, err := tx.Query(ctx, `SELECT subcommand, argument_shape, invocation_count, last_run_at FROM command_analytics_user_origin_counters WHERE device_id=$1 AND window_started_at=$2 AND window_ended_at=$3 ORDER BY subcommand,argument_shape`, id, window.StartedAt, window.EndedAt)
	if err != nil {
		return UserOriginAvailability{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var c Counter
		var n int64
		if err := rows.Scan(&c.Subcommand, &c.ArgumentShape, &n, &c.LastRunAt); err != nil || n <= 0 {
			return UserOriginAvailability{}, ErrInvalidInput
		}
		window.Truncated = window.Truncated || uint64(n) > maximumInvocationCount
		c.InvocationCount = min(uint64(n), maximumInvocationCount)
		c.LastRunAt = c.LastRunAt.UTC()
		window.Counters = append(window.Counters, c)
	}
	if err := rows.Err(); err != nil {
		return UserOriginAvailability{}, err
	}
	result.WindowAcceptedAt = ptrTime(acceptedAt.UTC())
	result.Window = &window
	return result, nil
}

func ptrTime(value time.Time) *time.Time { return &value }

// DeviceExists reports whether device identifies a managed endpoint.
func (s *Store) DeviceExists(ctx context.Context, device string) (bool, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return false, ErrInvalidInput
	}
	id, err := canonicalid.Read(device)
	if err != nil {
		return false, ErrInvalidInput
	}
	return analyticsRead(ctx, s.pool, func(db analyticsReader) (bool, error) {
		var exists bool
		if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM managed_endpoints WHERE id = $1)`, id).Scan(&exists); err != nil {
			return false, err
		}
		return exists, nil
	})
}

// Fleet returns at most limit devices with retained analytics.  When the
// device bound is reached, the final returned device is marked truncated so
// callers cannot mistake the result for a complete fleet listing.
func (s *Store) Fleet(ctx context.Context, device string, limit uint64) ([]FleetDevice, error) {
	if s == nil || s.pool == nil || ctx == nil || limit <= 0 {
		return nil, ErrInvalidInput
	}
	var filter *uuid.UUID
	if device != "" {
		id, err := canonicalid.Read(device)
		if err != nil {
			return nil, ErrInvalidInput
		}
		filter = &id
	}
	return analyticsRead(ctx, s.pool, func(db analyticsReader) ([]FleetDevice, error) {
		rows, err := db.Query(ctx, `
		WITH selected_devices AS (
			SELECT DISTINCT device_id
			FROM command_analytics_windows
			WHERE ($1::uuid IS NULL OR device_id = $1)
			ORDER BY device_id
			LIMIT $2
		)
		SELECT selected_devices.device_id::text, bool_or(w.truncated),
		       c.subcommand, c.argument_shape, sum(c.invocation_count), max(c.last_run_at)
		FROM selected_devices
		JOIN command_analytics_windows AS w USING (device_id)
		LEFT JOIN command_analytics_counters AS c USING (device_id, window_started_at, window_ended_at)
		GROUP BY selected_devices.device_id, c.subcommand, c.argument_shape
		ORDER BY selected_devices.device_id, c.subcommand, c.argument_shape`, filter, limit+1)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		result := []FleetDevice{}
		index := map[string]int{}
		for rows.Next() {
			var deviceID, subcommand, shape *string
			var truncated *bool
			var count pgtype.Numeric
			var lastRunAt *time.Time
			if err := rows.Scan(&deviceID, &truncated, &subcommand, &shape, &count, &lastRunAt); err != nil {
				return nil, err
			}
			if deviceID == nil || truncated == nil {
				return nil, ErrInvalidInput
			}
			position, ok := index[*deviceID]
			if !ok {
				position = len(result)
				index[*deviceID] = position
				result = append(result, FleetDevice{DeviceID: *deviceID, Truncated: *truncated})
			}
			if subcommand == nil && shape == nil && !count.Valid && lastRunAt == nil {
				continue
			}
			if subcommand == nil || shape == nil || !count.Valid || lastRunAt == nil || count.Int == nil || count.Int.Sign() <= 0 {
				return nil, ErrInvalidInput
			}
			// PostgreSQL sums bigint counts as numeric. If this positive integer
			// cannot fit in int64, it is already above the protocol maximum.
			n := maximumInvocationCount
			if total, err := count.Int64Value(); err == nil && total.Int64 > 0 && total.Int64 <= int64(maximumInvocationCount) {
				n = uint64(total.Int64)
			} else {
				result[position].Truncated = true
			}
			result[position].Counters = append(result[position].Counters, Counter{Subcommand: *subcommand, ArgumentShape: *shape, InvocationCount: n, LastRunAt: lastRunAt.UTC()})
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
		if uint64(len(result)) > limit {
			result = result[:int(limit)] //nolint:gosec // this branch proves limit is less than the int-sized result length
			result[len(result)-1].Truncated = true
		}
		return result, nil
	})
}

type analyticsReader interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

// Read an agent's analytics and its live grant from one database snapshot.
func analyticsRead[T any](ctx context.Context, pool *pgxpool.Pool, read func(analyticsReader) (T, error)) (T, error) {
	actor, delegated := auth.AdmittedAgent(ctx)
	if !delegated {
		return read(pool)
	}
	var zero T
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return zero, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := auth.RequireAgentGrant(ctx, tx, actor, authz.CommandsRead, false); err != nil {
		return zero, err
	}
	value, err := read(tx)
	if err != nil {
		return zero, err
	}
	if err := tx.Commit(ctx); err != nil {
		return zero, err
	}
	return value, nil
}
