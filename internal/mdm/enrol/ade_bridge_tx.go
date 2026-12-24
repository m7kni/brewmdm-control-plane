package enrol

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// The bridge deliberately reduces database errors to closed refusals. Observe
// its statements before that reduction, retaining only a known rollback code.
// Use the same transaction identity for reservation, recording and recheck.
type adeBridgeTx struct {
	pgx.Tx
	rollback string
}

func adeRollbackCode(err error) string {
	if err == nil {
		return ""
	}
	var rollback adeBridgeRollback
	if errors.As(err, &rollback) {
		return rollback.code
	}
	var dbErr *pgconn.PgError
	if errors.As(err, &dbErr) && (dbErr.Code == "40P01" || dbErr.Code == "40001") {
		return dbErr.Code
	}
	return ""
}

func (tx *adeBridgeTx) observe(err error) error {
	if code := adeRollbackCode(err); code != "" {
		tx.rollback = code
	}
	return err
}

func (tx *adeBridgeTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	tag, err := tx.Tx.Exec(ctx, sql, args...)
	return tag, tx.observe(err)
}

func (tx *adeBridgeTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return adeBridgeRow{tx.Tx.QueryRow(ctx, sql, args...), tx}
}

type adeBridgeRow struct {
	pgx.Row
	tx *adeBridgeTx
}

func (r adeBridgeRow) Scan(dest ...any) error { return r.tx.observe(r.Row.Scan(dest...)) }

func (tx *adeBridgeTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	rows, err := tx.Tx.Query(ctx, sql, args...)
	if err != nil {
		return rows, tx.observe(err)
	}
	return adeBridgeRows{rows, tx}, nil
}

type adeBridgeRows struct {
	pgx.Rows
	tx *adeBridgeTx
}

func (r adeBridgeRows) Err() error { return r.tx.observe(r.Rows.Err()) }

// Keep the refusal's message, telemetry and error chain. Database details
// never leave the bridge, even when the last attempt fails.
type adeBridgeRollback struct {
	error
	code string
}

func (e adeBridgeRollback) Unwrap() error { return e.error }
