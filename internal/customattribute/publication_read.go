package customattribute

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// PublicationRead belongs to one read-committed output transaction. Publishers
// lock the actor before updating the singleton. Readers must finish all normal
// locks (including revision-author FKs and signer checks) before taking SHARE:
// waiting on a publisher from inside those locks can invert the writer order.
type PublicationRead struct {
	observed bool
	revision int64
}

// Observe snapshots the singleton before the first attribute read. Subsequent
// lookups, including after a parked command, must use the same snapshot.
func (r *PublicationRead) Observe(ctx context.Context, tx pgx.Tx) error {
	if r.observed {
		return nil
	}
	if err := tx.QueryRow(ctx, `SELECT current_revision FROM custom_attribute_state WHERE singleton`).Scan(&r.revision); err != nil {
		return err
	}
	r.observed = true
	return nil
}

var errPublicationMoved = errors.New("custom attribute publication changed or busy")

// Confirm is the final statement before commit. A publisher either precedes
// this check (retry), is still writing (retry), or waits until output commits.
func (r *PublicationRead) Confirm(ctx context.Context, tx pgx.Tx) error {
	if !r.observed {
		return nil
	}
	var current int64
	if err := tx.QueryRow(ctx, `SELECT current_revision FROM custom_attribute_state WHERE singleton FOR SHARE NOWAIT`).Scan(&current); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "55P03" {
			return errPublicationMoved
		}
		return err
	}
	if current != r.revision {
		return errPublicationMoved
	}
	return nil
}

// DecideWithPublication retries only a final refusal, never a failed commit or
// rollback. Each call to attempt owns a fresh transaction and all staged output.
// Stay within the cohort source fence's five attempts and the caller deadline.
func DecideWithPublication(ctx context.Context, decision string, attempt func(*PublicationRead) error) error {
	const attempts = 5
	for i := range attempts {
		if i != 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(50 * time.Millisecond):
			}
		}
		err := attempt(&PublicationRead{})
		var joined interface{ Unwrap() []error }
		if !errors.Is(err, errPublicationMoved) || errors.As(err, &joined) {
			return err
		}
	}
	obs.Logger(ctx).WarnContext(ctx, "custom attribute publication still busy; retry next cycle", "decision", decision)
	return ErrUnavailable
}
