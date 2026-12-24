package command

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type failingRowTx struct {
	pgx.Tx
	err error
}

func (tx failingRowTx) QueryRow(context.Context, string, ...any) pgx.Row { return tx }

func (tx failingRowTx) Scan(...any) error { return tx.err }

func TestLockCommandAttemptDoesNotRefuseOnADatabaseFailure(t *testing.T) {
	t.Parallel()
	for dbErr, want := range map[error]error{
		pgx.ErrNoRows:                   ErrUnauthorized,
		errors.New("connection broken"): ErrUnavailable,
	} {
		if _, _, _, err := lockCommandAttempt(t.Context(), failingRowTx{err: dbErr}, uuid.New(), uuid.New(), uuid.New()); !errors.Is(err, want) {
			t.Errorf("%v gave %v, want %v", dbErr, err, want)
		}
	}
}
