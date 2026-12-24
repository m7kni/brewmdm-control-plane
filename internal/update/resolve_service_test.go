package update

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func TestResolveRetryableTransactionErrorAcceptsOnlyPostgresRetryStates(t *testing.T) {
	tests := []struct {
		name  string
		code  string
		want  bool
		cause obs.EndpointUpdateResolveRetryCause
	}{
		{name: "serialization", code: "40001", want: true, cause: obs.EndpointUpdateResolveRetrySerialization},
		{name: "deadlock", code: "40P01", want: true, cause: obs.EndpointUpdateResolveRetryDeadlock},
		{name: "integrity", code: "23505", want: false},
		{name: "authorization", code: "42501", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := errors.Join(ErrUnavailable, &pgconn.PgError{Code: test.code})
			if got := resolveRetryableTransactionError(err); got != test.want {
				t.Fatalf("resolveRetryableTransactionError(%s) = %t, want %t", test.code, got, test.want)
			}
			if test.want && resolveRetryCause(err) != test.cause {
				t.Fatalf("resolveRetryCause(%s) = %q, want %q", test.code, resolveRetryCause(err), test.cause)
			}
		})
	}
}
