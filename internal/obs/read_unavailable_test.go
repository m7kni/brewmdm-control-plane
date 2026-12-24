package obs_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func TestFailureAttribute(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want slog.Attr
	}{
		{&pgconn.PgError{Code: "40P01", Message: "private"}, slog.String("db.sqlstate", "40P01")},
		{&pgconn.PgError{Code: "wrong", Message: "private"}, slog.String("error.type", "database")},
		{&pgconn.PgError{Code: "none"}, slog.String("error.type", "database")},
		{context.Canceled, slog.String("error.type", "cancelled")},
		{context.DeadlineExceeded, slog.String("error.type", "deadline")},
		{errors.New("private"), slog.String("error.type", "other")},
	} {
		if got := obs.FailureAttribute(fmt.Errorf("private: %w", tc.err)); !got.Equal(tc.want) {
			t.Errorf("got %s, want %s", got, tc.want)
		}
	}
}
