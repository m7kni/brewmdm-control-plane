package endpoint

import (
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/agentrollout"
)

// Only an answer about the claim may end an agent's enrolment (#4812).
func TestClaimFailureSeparatesRefusalsFromFaults(t *testing.T) {
	t.Parallel()
	violation := fmt.Errorf("complete match: %w", &pgconn.PgError{Code: "23514"})
	for _, test := range []struct {
		name                     string
		err                      error
		refused, refusedForMatch bool
	}{
		{"a check that failed", nil, true, true},
		{"no row", fmt.Errorf("read claim: %w", pgx.ErrNoRows), true, true},
		{"already a refusal", ErrClaimUnavailable, true, true},
		{"a delivery that changed", agentrollout.ErrUnavailable, true, true},
		{"the schema refuses a match", violation, false, true},
		{"a duplicate write", &pgconn.PgError{Code: "23505"}, false, false},
		{"a statement that was stopped", &pgconn.PgError{Code: "57014"}, false, false},
		{"a lost connection", errors.New("connection broken"), false, false},
		{"a busy Mac", errDeviceChannelBusy, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if got := claimFailure(test.err); errors.Is(got, ErrClaimUnavailable) != test.refused || !test.refused && !errors.Is(got, test.err) {
				t.Errorf("claimFailure = %v, want refusal %t", got, test.refused)
			}
			if got := readerPairFailure(test.err); errors.Is(got, ErrClaimUnavailable) != test.refusedForMatch {
				t.Errorf("readerPairFailure = %v, want refusal %t", got, test.refusedForMatch)
			}
		})
	}
}
