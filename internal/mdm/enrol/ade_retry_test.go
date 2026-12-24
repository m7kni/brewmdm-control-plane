package enrol

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestADETransactionRetryGuards(t *testing.T) {
	for _, tc := range []struct {
		name    string
		attempt uuid.UUID
		cancel  bool
	}{
		{"direct", uuid.Nil, false},
		{"cancelled browser", uuid.New(), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			failure := fmt.Errorf("transaction: %w", &pgconn.PgError{Code: "40001"})
			calls := 0
			err := runADETransaction(ctx, tc.attempt, func() error {
				calls++
				if tc.cancel {
					cancel()
				}
				return failure
			})
			if calls != 1 || !errors.Is(err, failure) {
				t.Fatalf("got %d calls and %v, want one call and original error", calls, err)
			}
		})
	}
}
