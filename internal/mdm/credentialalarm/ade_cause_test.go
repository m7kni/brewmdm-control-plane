package credentialalarm

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
)

const secretText = "alice@example.test token=SECRET-VALUE"

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout " + secretText }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

func TestClassifyADEFailureLabelsEachCauseWithoutErrorText(t *testing.T) {
	pg := func(code string) error {
		return fmt.Errorf("wrapped: %w", &pgconn.PgError{Code: code, Message: secretText, Detail: secretText})
	}
	cases := []struct {
		name string
		err  error
		want FailureCause
	}{
		{"custody unavailable", ade.ErrCustodyUnavailable, FailureCauseCustodyUnavailable},
		{"conversion required", fmt.Errorf("x: %w", ade.ErrConversionRequired), FailureCauseConversionRequired},
		{"stale import", ade.ErrStaleImport, FailureCauseStaleImport},
		{"server changed", ade.ErrServerChanged, FailureCauseServerChanged},
		{"account hint changed", ade.ErrAccountHintChanged, FailureCauseAccountHintChanged},
		{"invalid", ErrInvalid, FailureCauseInvalid},
		{"context deadline", fmt.Errorf("read: %w", context.DeadlineExceeded), FailureCauseDeadline},
		{"network timeout", timeoutError{}, FailureCauseDeadline},
		{"statement timeout", pg("57014"), FailureCauseDeadline},
		{"lock timeout", pg("55P03"), FailureCauseLockTimeout},
		{"serialization failure", pg("40001"), FailureCauseSerialization},
		{"deadlock", pg("40P01"), FailureCauseSerialization},
		{"connection exception", pg("08006"), FailureCauseConnection},
		{"admin shutdown", pg("57P01"), FailureCauseConnection},
		{"connect error", &pgconn.ConnectError{Config: &pgconn.Config{}}, FailureCauseConnection},
		{"other database error", pg("23505"), FailureCauseDatabase},
		{"unknown error", errors.New(secretText), FailureCauseOther},
		{"nil error", nil, FailureCauseOther},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyADEFailure(tc.err)
			if got != tc.want {
				t.Fatalf("cause=%q, want %q", got, tc.want)
			}
			if strings.Contains(string(got), "SECRET") || strings.Contains(string(got), "alice") {
				t.Fatalf("cause %q carries error text", got)
			}
		})
	}
}
