package cohort

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// captureReadAhead is how many targets one capture statement covers. It bounds
// what a capture holds in memory at once, not what it can target.
const captureReadAhead = 500

// targetWindow reads one kind of source for a run of targets at a time and
// hands it out per target. A capture visits its targets in order, so a source
// costs a statement per window and not one per target.
type targetWindow[T any] struct {
	ids  []uuid.UUID
	at   map[uuid.UUID]int
	size int
	held map[uuid.UUID]T
	read func(context.Context, pgx.Tx, []uuid.UUID) (map[uuid.UUID]T, error)
}

func newTargetWindow[T any](size int, ids []uuid.UUID, read func(context.Context, pgx.Tx, []uuid.UUID) (map[uuid.UUID]T, error)) *targetWindow[T] {
	at := make(map[uuid.UUID]int, len(ids))
	for i, id := range ids {
		at[id] = i
	}
	return &targetWindow[T]{ids: ids, at: at, size: max(size, 1), read: read}
}

// get returns the target's source, or T's zero value when the read found none.
//
// A refusal belongs to the target that causes it. When a window is refused, by a
// bound its targets exceed together or by one unreadable target, the read is
// repeated for fewer targets. The error returned is always that of a read for
// this target alone, so a target ahead of this one cannot fail it.
func (w *targetWindow[T]) get(ctx context.Context, tx pgx.Tx, id uuid.UUID) (T, error) {
	if value, ok := w.held[id]; ok {
		return value, nil
	}
	var none T
	at, ok := w.at[id]
	if !ok {
		return none, ErrUnavailable
	}
	for {
		batch := w.ids[at:min(at+w.size, len(w.ids))]
		values, err := w.read(ctx, tx, batch)
		if err == nil {
			w.held = make(map[uuid.UUID]T, len(batch))
			for _, target := range batch {
				w.held[target] = values[target]
			}
			return w.held[id], nil
		}
		// A failed statement ends the transaction: there is nothing to retry.
		var database *pgconn.PgError
		if len(batch) == 1 || ctx.Err() != nil || errors.As(err, &database) {
			return none, err
		}
		w.size = len(batch) / 2
	}
}
