// Package commandanalytics persists closed-vocabulary command aggregates.
package commandanalytics

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-protocol/go/brewcommandtelemetry"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/devicedb"
)

var ErrInvalidInput = errors.New("command analytics input is invalid")
var ErrUserOriginDisabled = errors.New("user-origin command analytics is disabled")

// ErrDeviceInactive refuses a report from a device that was revoked or retired
// while the report was arriving.
var ErrDeviceInactive = errors.New("command analytics device is not active")

const UserOriginFreshness = 15 * time.Minute

const maximumInvocationCount = brewcommandtelemetry.BrewCommandTelemetryV1MaximumInvocationCount
const reportFutureSkew = time.Duration(protocol.DeviceFactsV1MaximumFutureSkewSeconds) * time.Second

type UserOriginStatus string

const (
	UserOriginExternalManagerPresent    UserOriginStatus = "external-manager-present"
	UserOriginCollisionCheckUnavailable UserOriginStatus = "collision-check-unavailable"
	UserOriginShimAbsent                UserOriginStatus = "shim-absent"
	UserOriginShimInvalid               UserOriginStatus = "shim-invalid"
	UserOriginHandoffUnavailable        UserOriginStatus = "handoff-unavailable"
	UserOriginAvailable                 UserOriginStatus = "available"
	UserOriginOwnerDisabled             UserOriginStatus = "owner-disabled"
	UserOriginNoCurrentWindow           UserOriginStatus = "no-current-user-window"
)

type Counter struct {
	Subcommand, ArgumentShape string
	InvocationCount           uint64
	LastRunAt                 time.Time
}
type Window struct {
	StartedAt, EndedAt time.Time
	Truncated          bool
	Counters           []Counter
}
type Store struct {
	pool                 *pgxpool.Pool
	userOriginWindowRead func()
}

func NewStore(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

func (s *Store) Record(ctx context.Context, device string, telemetry brewcommandtelemetry.TelemetryV1) error {
	if s == nil || s.pool == nil || ctx == nil {
		return ErrInvalidInput
	}
	id, err := canonicalid.Read(device)
	if err != nil {
		return ErrInvalidInput
	}
	if _, err := brewcommandtelemetry.EncodeV1(telemetry); err != nil {
		return ErrInvalidInput
	}
	start, err := time.Parse(time.RFC3339, telemetry.WindowStartedAt)
	if err != nil {
		return ErrInvalidInput
	}
	end, err := time.Parse(time.RFC3339, telemetry.WindowEndedAt)
	latest := time.Now().Add(reportFutureSkew)
	if err != nil || end.After(latest) {
		return ErrInvalidInput
	}
	return store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := requireActiveDevice(ctx, tx, id); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO command_analytics_windows (device_id, window_started_at, window_ended_at, truncated, accepted_at) VALUES ($1,$2,$3,$4,clock_timestamp()) ON CONFLICT (device_id, window_started_at, window_ended_at) DO UPDATE SET truncated = command_analytics_windows.truncated OR EXCLUDED.truncated, accepted_at = EXCLUDED.accepted_at`, id, start.UTC(), end.UTC(), telemetry.Truncated)
		if err != nil {
			return err
		}
		for _, counter := range telemetry.Counters {
			if counter.InvocationCount > maximumInvocationCount {
				return ErrInvalidInput
			}
			last, parseErr := time.Parse(time.RFC3339, counter.LastRunAt)
			if parseErr != nil || last.After(latest) {
				return ErrInvalidInput
			}
			_, err = tx.Exec(ctx, `INSERT INTO command_analytics_counters (device_id, window_started_at, window_ended_at, subcommand, argument_shape, invocation_count, last_run_at) VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (device_id, window_started_at, window_ended_at, subcommand, argument_shape) DO UPDATE SET invocation_count = GREATEST(command_analytics_counters.invocation_count, EXCLUDED.invocation_count), last_run_at = GREATEST(command_analytics_counters.last_run_at, EXCLUDED.last_run_at)`, id, start.UTC(), end.UTC(), string(counter.Subcommand), string(counter.ArgumentShape), int64(counter.InvocationCount), last.UTC())
			if err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) RecordUserOrigin(ctx context.Context, device string, telemetry brewcommandtelemetry.TelemetryV1) error {
	return s.record(ctx, device, telemetry, true)
}

func (s *Store) record(ctx context.Context, device string, telemetry brewcommandtelemetry.TelemetryV1, userOrigin bool) error {
	if !userOrigin {
		return s.Record(ctx, device, telemetry)
	}
	if s == nil || s.pool == nil || ctx == nil {
		return ErrInvalidInput
	}
	id, err := canonicalid.Read(device)
	if err != nil {
		return ErrInvalidInput
	}
	if _, err := brewcommandtelemetry.EncodeV1(telemetry); err != nil {
		return ErrInvalidInput
	}
	start, err := time.Parse(time.RFC3339, telemetry.WindowStartedAt)
	if err != nil {
		return ErrInvalidInput
	}
	end, err := time.Parse(time.RFC3339, telemetry.WindowEndedAt)
	latest := time.Now().Add(reportFutureSkew)
	if err != nil || end.After(latest) {
		return ErrInvalidInput
	}
	return store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := requireActiveDevice(ctx, tx, id); err != nil {
			return err
		}
		var enabled bool
		if err := tx.QueryRow(ctx, `SELECT enabled FROM command_analytics_user_origin_control WHERE singleton FOR UPDATE`).Scan(&enabled); err != nil {
			return err
		}
		if !enabled {
			return ErrUserOriginDisabled
		}
		if _, err := tx.Exec(ctx, `INSERT INTO command_analytics_user_origin_windows (device_id, window_started_at, window_ended_at, truncated, accepted_at) VALUES ($1,$2,$3,$4,clock_timestamp()) ON CONFLICT (device_id, window_started_at, window_ended_at) DO UPDATE SET truncated = command_analytics_user_origin_windows.truncated OR EXCLUDED.truncated, accepted_at = EXCLUDED.accepted_at`, id, start.UTC(), end.UTC(), telemetry.Truncated); err != nil {
			return err
		}
		for _, counter := range telemetry.Counters {
			if counter.InvocationCount > maximumInvocationCount {
				return ErrInvalidInput
			}
			last, parseErr := time.Parse(time.RFC3339, counter.LastRunAt)
			if parseErr != nil || last.After(latest) {
				return ErrInvalidInput
			}
			if _, err := tx.Exec(ctx, `INSERT INTO command_analytics_user_origin_counters (device_id, window_started_at, window_ended_at, subcommand, argument_shape, invocation_count, last_run_at) VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (device_id, window_started_at, window_ended_at, subcommand, argument_shape) DO UPDATE SET invocation_count = GREATEST(command_analytics_user_origin_counters.invocation_count, EXCLUDED.invocation_count), last_run_at = GREATEST(command_analytics_user_origin_counters.last_run_at, EXCLUDED.last_run_at)`, id, start.UTC(), end.UTC(), string(counter.Subcommand), string(counter.ArgumentShape), int64(counter.InvocationCount), last.UTC()); err != nil {
				return err
			}
		}
		return nil
	})
}

func requireActiveDevice(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	locked, err := devicedb.New(tx).LockActiveDeviceForReport(ctx, pgtype.UUID{Bytes: id, Valid: true})
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !locked.Valid {
		return ErrDeviceInactive
	}
	return err
}

func validUserOriginStatus(status UserOriginStatus) bool {
	switch status {
	case UserOriginExternalManagerPresent, UserOriginCollisionCheckUnavailable, UserOriginShimAbsent, UserOriginShimInvalid, UserOriginHandoffUnavailable, UserOriginAvailable:
		return true
	}
	return false
}

func (s *Store) RecordUserOriginStatus(ctx context.Context, device string, status UserOriginStatus) error {
	if s == nil || s.pool == nil || ctx == nil || !validUserOriginStatus(status) {
		return ErrInvalidInput
	}
	id, err := canonicalid.Read(device)
	if err != nil {
		return ErrInvalidInput
	}
	return store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := requireActiveDevice(ctx, tx, id); err != nil {
			return err
		}
		var enabled bool
		if err := tx.QueryRow(ctx, `SELECT enabled FROM command_analytics_user_origin_control WHERE singleton FOR UPDATE`).Scan(&enabled); err != nil {
			return err
		}
		if !enabled {
			return ErrUserOriginDisabled
		}
		_, err := tx.Exec(ctx, `INSERT INTO command_analytics_user_origin_statuses (device_id,status,accepted_at) VALUES ($1,$2,clock_timestamp()) ON CONFLICT (device_id) DO UPDATE SET status=EXCLUDED.status, accepted_at=EXCLUDED.accepted_at`, id, string(status))
		return err
	})
}

func (s *Store) Windows(ctx context.Context, device string) ([]Window, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return nil, ErrInvalidInput
	}
	id, err := canonicalid.Read(device)
	if err != nil {
		return nil, ErrInvalidInput
	}
	return analyticsRead(ctx, s.pool, func(db analyticsReader) ([]Window, error) {
		rows, err := db.Query(ctx, `SELECT w.window_started_at, w.window_ended_at, w.truncated, c.subcommand, c.argument_shape, c.invocation_count, c.last_run_at FROM command_analytics_windows w LEFT JOIN command_analytics_counters c USING (device_id, window_started_at, window_ended_at) WHERE w.device_id = $1 ORDER BY w.window_started_at, c.subcommand, c.argument_shape`, id)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		result := []Window{}
		index := map[string]int{}
		for rows.Next() {
			var w Window
			var c Counter
			var subcommand, shape *string
			var count *int64
			var last *time.Time
			if err := rows.Scan(&w.StartedAt, &w.EndedAt, &w.Truncated, &subcommand, &shape, &count, &last); err != nil {
				return nil, err
			}
			key := w.StartedAt.UTC().String() + w.EndedAt.UTC().String()
			position, ok := index[key]
			if !ok {
				position = len(result)
				index[key] = position
				result = append(result, w)
			}
			if subcommand != nil {
				if *count <= 0 || last == nil {
					return nil, ErrInvalidInput
				}
				n := uint64(*count)
				result[position].Truncated = result[position].Truncated || n > maximumInvocationCount
				c = Counter{Subcommand: *subcommand, ArgumentShape: *shape, InvocationCount: min(n, maximumInvocationCount), LastRunAt: last.UTC()}
				result[position].Counters = append(result[position].Counters, c)
			}
		}
		return result, rows.Err()
	})
}

// Sweep removes a bounded batch of windows that ended or were accepted strictly before cutoff.
func Sweep(ctx context.Context, tx pgx.Tx, cutoff time.Time, batch int32) (int64, error) {
	if ctx == nil || tx == nil || cutoff.IsZero() || batch <= 0 {
		return 0, ErrInvalidInput
	}
	var deleted int64
	err := tx.QueryRow(ctx, `
		WITH owned_candidates AS (
			SELECT 'owned'::text AS origin, device_id, window_started_at, window_ended_at
			FROM command_analytics_windows
			WHERE window_ended_at < $1 OR accepted_at < $1
			ORDER BY window_ended_at, device_id
			LIMIT $2
			FOR UPDATE SKIP LOCKED
		), user_origin_candidates AS (
			SELECT 'user-origin'::text AS origin, device_id, window_started_at, window_ended_at
			FROM command_analytics_user_origin_windows
			WHERE window_ended_at < $1 OR accepted_at < $1
			ORDER BY window_ended_at, device_id
			LIMIT $2
			FOR UPDATE SKIP LOCKED
		), candidates AS (
			SELECT * FROM owned_candidates
			UNION ALL
			SELECT * FROM user_origin_candidates
			ORDER BY window_ended_at, device_id, origin
			LIMIT $2
		), removed_owned AS (
			DELETE FROM command_analytics_windows w USING candidates c
			WHERE c.origin='owned' AND (w.device_id,w.window_started_at,w.window_ended_at) = (c.device_id,c.window_started_at,c.window_ended_at)
			RETURNING 1
		), removed_user_origin AS (
			DELETE FROM command_analytics_user_origin_windows w USING candidates c
			WHERE c.origin='user-origin' AND (w.device_id,w.window_started_at,w.window_ended_at) = (c.device_id,c.window_started_at,c.window_ended_at)
			RETURNING 1
		)
		SELECT (SELECT count(*) FROM removed_owned) + (SELECT count(*) FROM removed_user_origin)
	`, cutoff.UTC(), batch).Scan(&deleted)
	return deleted, err
}
