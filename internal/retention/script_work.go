package retention

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// Script work has fixed windows, not an owner-selected one: a run keeps its
// output for 90 days, and a document that no run answers goes after 30.
const (
	scriptRunDays      = 90
	scriptDocumentDays = 30
)

// scriptWorkSweep is what one pass removed, each with the cutoff it used.
type scriptWorkSweep struct {
	runCutoff, documentCutoff time.Time
	runs, documents           int64
}

// sweepScriptWork runs inside the command output class, whose window is always
// bounded, so it always runs. It spends only that run's remaining batch.
//
// The answer to a once-only assignment loses its record, output and document but
// keeps its row. Without it the script would be sent again.
func sweepScriptWork(ctx context.Context, tx pgx.Tx, now time.Time, remaining int64) (scriptWorkSweep, error) {
	sweep := scriptWorkSweep{runCutoff: now.UTC().AddDate(0, 0, -scriptRunDays), documentCutoff: now.UTC().AddDate(0, 0, -scriptDocumentDays)}
	var relation *string
	if err := tx.QueryRow(ctx, `SELECT to_regclass('public.script_work_runs')::text`).Scan(&relation); err != nil {
		return scriptWorkSweep{}, ErrUnavailable
	}
	if relation == nil || remaining <= 0 {
		return sweep, nil
	}
	if err := tx.QueryRow(ctx, `WITH expired AS MATERIALIZED (
		SELECT device_id,run_id,spent AND trigger_kind='assignment' AS keep FROM script_work_runs
		WHERE expired_at IS NULL AND received_at<=$1 ORDER BY received_at,device_id,run_id LIMIT $2
	), kept AS (
		UPDATE script_work_runs r SET expired_at=$3,document_id=NULL,record=NULL,stdout_text=NULL,stdout_truncated=NULL,stderr_text=NULL,stderr_truncated=NULL
		FROM expired e WHERE e.keep AND r.device_id=e.device_id AND r.run_id=e.run_id RETURNING 1
	), removed AS (
		DELETE FROM script_work_runs r USING expired e WHERE NOT e.keep AND r.device_id=e.device_id AND r.run_id=e.run_id RETURNING 1
	) SELECT (SELECT count(*) FROM kept)+(SELECT count(*) FROM removed)`, sweep.runCutoff, remaining, now.UTC()).Scan(&sweep.runs); err != nil {
		return scriptWorkSweep{}, ErrUnavailable
	}
	if remaining -= sweep.runs; remaining <= 0 {
		return sweep, nil
	}
	// The entries go with their document.
	command, err := tx.Exec(ctx, `DELETE FROM script_work_documents WHERE id IN (
		SELECT d.id FROM script_work_documents d WHERE d.signed_at<=$1
		AND NOT EXISTS (SELECT FROM script_work_runs r WHERE r.document_id=d.id)
		ORDER BY d.signed_at,d.id LIMIT $2)`, sweep.documentCutoff, remaining)
	if err != nil {
		return scriptWorkSweep{}, ErrUnavailable
	}
	sweep.documents = command.RowsAffected()
	return sweep, nil
}
