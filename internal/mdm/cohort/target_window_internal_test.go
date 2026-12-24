package cohort

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// A refused window is repeated for fewer targets, so a target meets the bounds
// it would meet alone and a bad target fails only when its own turn comes.
func TestTargetWindowRefusesOnlyTheTargetThatExceedsItsBound(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	refused := errors.New("refused")
	ids := make([]uuid.UUID, 8)
	for i := range ids {
		ids[i] = uuid.New()
	}
	// Any two targets fit together, three do not, and the sixth fits nowhere.
	reads := [][]uuid.UUID{}
	window := newTargetWindow(8, ids, func(_ context.Context, _ pgx.Tx, batch []uuid.UUID) (map[uuid.UUID]int, error) {
		reads = append(reads, batch)
		if len(batch) > 2 || slices.Contains(batch, ids[5]) {
			return nil, refused
		}
		values := map[uuid.UUID]int{}
		for _, id := range batch {
			if at := slices.Index(ids, id); at != 1 {
				values[id] = at + 1
			}
		}
		return values, nil
	})
	for i, id := range ids {
		value, err := window.get(ctx, nil, id)
		switch {
		case i == 5:
			if !errors.Is(err, refused) {
				t.Fatalf("the refused target returned %d, %v", value, err)
			}
		case err != nil:
			t.Fatalf("target %d was refused for another target: %v", i, err)
		case i == 1 && value != 0, i != 1 && value != i+1:
			t.Fatalf("target %d read %d", i, value)
		}
	}
	if len(reads[0]) != 8 || len(reads[1]) != 4 || len(reads[2]) != 2 {
		t.Fatalf("the window did not halve: %d reads", len(reads))
	}
	if _, err := window.get(ctx, nil, uuid.New()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("an unknown target returned %v", err)
	}
}

// A failed statement has ended the transaction, so it is returned as it is.
func TestTargetWindowDoesNotRepeatAFailedStatement(t *testing.T) {
	t.Parallel()
	ids := []uuid.UUID{uuid.New(), uuid.New(), uuid.New(), uuid.New()}
	reads := 0
	window := newTargetWindow(4, ids, func(context.Context, pgx.Tx, []uuid.UUID) (map[uuid.UUID]int, error) {
		reads++
		return nil, &pgconn.PgError{Code: "55P03"}
	})
	_, err := window.get(t.Context(), nil, ids[0])
	var database *pgconn.PgError
	if !errors.As(err, &database) || database.Code != "55P03" || reads != 1 {
		t.Fatalf("reads=%d err=%v", reads, err)
	}
}
