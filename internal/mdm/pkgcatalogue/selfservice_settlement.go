package pkgcatalogue

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// SweepSelfServiceFailures records one bounded page of observed failures.
// An unfinished or unavailable fulfilment stays open and is reconsidered on
// the next pass, not again on this page.
func SweepSelfServiceFailures(ctx context.Context, pool *pgxpool.Pool) (int, error) {
	if pool == nil {
		return 0, ErrInvalid
	}
	limit, err := pageBound()
	if err != nil {
		return 0, err
	}
	return sweepSelfServiceFailurePage(ctx, pool, limit)
}

func sweepSelfServiceFailurePage(ctx context.Context, pool *pgxpool.Pool, limit int) (int, error) {
	type work struct {
		position int64
		request  uuid.UUID
	}
	var recorded int
	var failures []error
	// Request generation, queue facts and delivery status must come from one
	// snapshot. In particular Authenticate can change generation and clear the
	// queue together; combining either side of that commit can mislabel a loss.
	err := storepkg.WithTx(ctx, pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		var after, through int64
		if err := tx.QueryRow(ctx, `SELECT after_position, through_position FROM mdm_self_service_failure_scan WHERE singleton FOR UPDATE`).Scan(&after, &through); err != nil {
			// Another node held the scan and moved it while this pass waited.
			// Its page is the one this pass would have read, so yield to it.
			var refused *pgconn.PgError
			if errors.As(err, &refused) && refused.Code == "40001" {
				return storepkg.ExpectedRollback(errSelfServiceScanTaken)
			}
			return err
		}
		if through == 0 {
			if err := tx.QueryRow(ctx, `SELECT COALESCE(max(position), 0) FROM mdm_self_service_failure_work`).Scan(&through); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, `SELECT w.position, w.request_id FROM mdm_self_service_failure_work w
 JOIN mdm_self_service_fulfilments f ON f.request_id = w.request_id
 WHERE w.position > $1 AND w.position <= $2 AND f.confirmed_at IS NULL
 AND NOT EXISTS (SELECT 1 FROM mdm_self_service_failure_outcomes o WHERE o.request_id = w.request_id)
 ORDER BY w.position LIMIT $3`, after, through, limit)
		if err != nil {
			return err
		}
		page, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (work, error) {
			var w work
			err := row.Scan(&w.position, &w.request)
			return w, err
		})
		if err != nil {
			return err
		}
		for _, w := range page {
			// A row error must roll back its outcome and audit together without
			// preventing an attempt at later rows. The open row itself is the
			// retry record, independent of this pass's attempted position.
			attempt, err := tx.Begin(ctx)
			if err != nil {
				return err
			}
			done, err := settleSelfServiceFailure(ctx, attempt, w.request)
			if err != nil {
				if rollbackErr := attempt.Rollback(ctx); rollbackErr != nil {
					return errors.Join(err, rollbackErr)
				}
				failures = append(failures, err)
			} else {
				if err := attempt.Commit(ctx); err != nil {
					return err
				}
				if done {
					recorded++
				}
			}
			after = w.position
		}
		if len(page) < limit || after == through {
			after, through = 0, 0
		}
		_, err = tx.Exec(ctx, `UPDATE mdm_self_service_failure_scan SET after_position = $1, through_position = $2 WHERE singleton`, after, through)
		return err
	})
	if errors.Is(err, errSelfServiceScanTaken) {
		return 0, nil
	}
	if err != nil {
		return 0, errors.Join(append(failures, err)...)
	}
	return recorded, mdm.TargetFailures(errors.Join(failures...))
}

var errSelfServiceScanTaken = errors.New("self-service failure scan is taken by another pass")

func settleSelfServiceFailure(ctx context.Context, tx pgx.Tx, request uuid.UUID) (bool, error) {
	var delivery uuid.UUID
	err := tx.QueryRow(ctx, `SELECT f.delivery_id FROM mdm_self_service_fulfilments f
 JOIN mdm_self_service_failure_work w ON w.request_id = f.request_id
 WHERE f.request_id = $1 AND f.confirmed_at IS NULL
 AND NOT EXISTS (SELECT 1 FROM mdm_self_service_failure_outcomes o WHERE o.request_id = w.request_id)
 FOR UPDATE OF f SKIP LOCKED`, request).Scan(&delivery)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	row, err := loadRequestRow(ctx, tx, request, false)
	if err != nil {
		return false, err
	}
	state, err := readRequestState(ctx, tx, row)
	if err != nil || state.State != RequestFailed {
		return false, err
	}
	if state.Reason == nil {
		return false, ErrObjectUnavailable
	}
	if *state.Reason == FailureReenrolled && (!row.issued.Valid || !row.current.Valid) {
		// A missing generation cannot prove that the enrolment changed.
		return false, nil
	}
	// The read projection can use queuedAt when it has no terminal instant.
	// A durable fact states when this pass observed the failure instead.
	observedAt, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return false, err
	}
	entry, err := audit.NewMDMSelfServiceFailure(audit.MDMSelfServiceFailure{
		Request: request, Item: row.item, Revision: row.revision, Device: row.device, Delivery: delivery,
		Reason: *state.Reason, ObservedAt: observedAt,
	})
	if err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_self_service_failure_outcomes (request_id, observed_at, reason) VALUES ($1, $2, $3)`, request, observedAt, *state.Reason); err != nil {
		return false, err
	}
	if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
		return false, err
	}
	if err := notification.RecordSubjectInTx(ctx, tx, notification.CatalogueDeliveryFailed, delivery.String(), &notification.Ref{Kind: notification.SubjectDevice, ID: row.device.String()}, &notification.Ref{Kind: notification.SubjectEnrolment, ID: row.enrolment.String()}); err != nil {
		return false, err
	}
	return true, nil
}
