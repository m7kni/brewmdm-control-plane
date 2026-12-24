// Package cataloguewake carries value-free hints to the standing catalogue sweep.
package cataloguewake

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const channel = "brewmdm_standing_catalogue_v1"

// Signal publishes only at commit. A hint does not carry an assignment,
// reauthorise a mutation or replace the durable periodic cursor.
func Signal(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_notify($1, '')`, channel)
	return err
}

// Listen subscribes a dedicated session. The caller must close the connection
// rather than returning a subscribed session to the pool.
func Listen(ctx context.Context, conn *pgx.Conn) error {
	_, err := conn.Exec(ctx, `LISTEN `+channel)
	return err
}

// SignalInventory wakes on a Mac's newly acknowledged list. The sweep checks
// completeness and freshness from durable results under the target lock.
func SignalInventory(ctx context.Context, tx pgx.Tx, enrolment pgtype.UUID) error {
	_, err := tx.Exec(ctx, `SELECT pg_notify($2, '') FROM mdm_enrolment_validation_target
 WHERE enrolment_id=$1 AND platform='macos'`, enrolment, channel)
	return err
}
