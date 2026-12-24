package retention

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// A batch holds its device channel locks until it commits, and status ingestion
// gives up after two seconds, so a batch takes few reports. The search for
// expired reports takes no lock, so it reads more at a time: reports that are
// kept stay at the front of the index, and every run passes over them. A run
// stops at the cutoff or once it has drained for this long; what is left waits
// for the next run.
const (
	statusReportsPerBatch     = 200
	statusReportBatchesInPage = 10
	statusReportDrainTime     = time.Minute
)

type statusReport struct {
	ID      uuid.UUID
	Channel string
}

// statusReportCursor is the last report a run has looked at.
type statusReportCursor struct {
	receivedAt time.Time
	id         uuid.UUID
}

// expiredStatusReports looks at the next page of DDM status reports past the raw
// evidence window, oldest first, and returns those nothing reads any more. The
// database holds the rule for which reports are expired. Asking it about one
// page at a time keeps it from working out the whole backlog for each batch.
// next is nil after the last page.
func expiredStatusReports(ctx context.Context, tx pgx.Tx, cutoff time.Time, after statusReportCursor, page int64) (expired []statusReport, next *statusReportCursor, err error) {
	present, err := statusReportRetentionPresent(ctx, tx)
	if err != nil || !present {
		return nil, nil, err
	}
	rows, err := tx.Query(ctx, `SELECT id,received_at FROM mdm_declaration_status_reports
WHERE received_at<$1 AND report<>'{}'::jsonb AND (received_at,id)>($2,$3) ORDER BY received_at,id LIMIT $4`, cutoff, after.receivedAt, after.id, page)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	var ids []uuid.UUID
	var last statusReportCursor
	if _, err := pgx.ForEachRow(rows, []any{&last.id, &last.receivedAt}, func() error {
		ids = append(ids, last.id)
		return nil
	}); err != nil {
		return nil, nil, ErrUnavailable
	}
	if len(ids) == 0 {
		return nil, nil, nil
	}
	rows, err = tx.Query(ctx, `SELECT id,channel FROM expired_mdm_declaration_status_reports($1) WHERE id=ANY($2::uuid[]) ORDER BY received_at,id`, cutoff, ids)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	if expired, err = pgx.CollectRows(rows, pgx.RowToStructByPos[statusReport]); err != nil {
		return nil, nil, ErrUnavailable
	}
	if int64(len(ids)) == page {
		next = &last
	}
	return expired, next, nil
}

// pruneStatusReports empties one batch of expired reports and drops their first
// receipts. The digest row stays, so the same report sent again is still known.
func pruneStatusReports(ctx context.Context, tx pgx.Tx, cutoff time.Time, batch []statusReport) (pruned int64, err error) {
	candidates := map[string][]uuid.UUID{}
	for _, report := range batch {
		candidates[report.Channel] = append(candidates[report.Channel], report.ID)
	}
	// Ingestion holds the channel lock while it names a report as a source. A
	// busy channel waits for the next run, so this never waits on a check-in.
	var locked []uuid.UUID
	for _, channel := range slices.Sorted(maps.Keys(candidates)) {
		acquired, err := mdm.TryLockDeviceChannel(ctx, tx, channel)
		if err != nil {
			return 0, ErrUnavailable
		}
		if acquired {
			locked = append(locked, candidates[channel]...)
		}
	}
	if len(locked) == 0 {
		return 0, nil
	}
	// The function reads the rule again, so a report named between the search
	// and the lock is passed over.
	if err := tx.QueryRow(ctx, `SELECT prune_mdm_declaration_status_reports($1::uuid[],$2)`, locked, cutoff).Scan(&pruned); err != nil {
		return 0, ErrUnavailable
	}
	return pruned, nil
}

// statusReportRetentionPresent is false on a schema without the status tables.
func statusReportRetentionPresent(ctx context.Context, tx pgx.Tx) (bool, error) {
	var present bool
	if err := tx.QueryRow(ctx, `SELECT to_regprocedure('public.expired_mdm_declaration_status_reports(timestamptz)') IS NOT NULL`).Scan(&present); err != nil {
		return false, ErrUnavailable
	}
	return present, nil
}
