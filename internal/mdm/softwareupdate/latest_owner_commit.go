package softwareupdate

import (
	"context"
	"errors"
)

// An unconfirmed COMMIT is a dependency failure, never a cohort refusal: its
// resolution may be stored. The entire call remains unreceipted and the owner
// may retry the same key. No database/connection error text reaches the caller.
var errLatestCommitUnconfirmed = errors.New("enforce-latest transaction outcome is unavailable")

func (o *LatestOwner) reconcileLatestCommit(ctx context.Context, txid string, commitErr error) error {
	// A lost client or operation deadline may be the cause of the COMMIT error.
	// Use a fresh connection, detached from cancellation but bounded by the same
	// protocol-owned operation timeout. One query: in-progress/forgotten/unknown
	// outcomes are not guessed, polled, or retried under invented timing limits.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), o.timeout)
	defer cancel()
	var status *string
	if err := o.pool.QueryRow(ctx, `SELECT pg_xact_status($1::text::xid8)`, txid).Scan(&status); err != nil || status == nil {
		return errLatestCommitUnconfirmed
	}
	switch *status {
	case "committed":
		return nil
	case "aborted":
		return commitErr
	default:
		return errLatestCommitUnconfirmed
	}
}
