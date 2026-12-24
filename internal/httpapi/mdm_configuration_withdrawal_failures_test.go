package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

func TestMDMConfigurationWithdrawalFailureClassesAreClosedAndRetryabilityIsHonest(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		err     error
		status  int
		message string
	}{
		"missing configuration":               {pgx.ErrNoRows, http.StatusNotFound, "withdrawal-not-found"},
		"invalid":                             {cohort.ErrInvalid, http.StatusBadRequest, "invalid-withdrawal-request"},
		"forbidden":                           {cohort.ErrForbidden, http.StatusForbidden, "withdrawal-forbidden"},
		"native refusal wraps class":          {fmt.Errorf("%w: %w", cohort.ErrForbidden, errors.New("detail stays internal")), http.StatusForbidden, "withdrawal-forbidden"},
		"stale preview":                       {cohort.ErrConflict, http.StatusConflict, "withdrawal-preview-stale"},
		"blocked target":                      {fmt.Errorf("%w: %w", cohort.ErrBlocked, errors.New("detail stays internal")), http.StatusConflict, "withdrawal-target-blocked"},
		"removal rights names only the class": {fmt.Errorf("%w: %w", cohort.ErrRemovalRights, errors.New("detail stays internal")), http.StatusForbidden, "withdrawal-removal-rights"},
		"layer claim cited":                   {cohort.ErrLayerClaimCited, http.StatusConflict, "withdrawal-layer-claim-cited"},
		"idempotency body mismatch":           {cohort.ErrIdempotencyMismatch, http.StatusUnprocessableEntity, "withdrawal-idempotency-mismatch"},
		"assignment owned by Git":             {&codeownership.Conflict{Code: "code-owned", ResourceKey: "office-wifi"}, http.StatusConflict, "withdrawal-code-owned"},
		"over the target bound":               {cohort.ErrTooLarge, http.StatusConflict, "withdrawal-too-large"},
		"update deadline":                     {&updateenforcement.Conflict{}, http.StatusConflict, "withdrawal-blocked-by-update-deadline"},
		"statement timeout is not stale":      {&pgconn.PgError{Code: "57014"}, http.StatusServiceUnavailable, "withdrawal-unavailable"},
		"unknown is retryable":                {errors.New("connection reset"), http.StatusServiceUnavailable, "withdrawal-unavailable"},
	} {
		status, message := withdrawalFailure(test.err)
		if status != test.status || message != test.message {
			t.Errorf("%s: got %d %q, want %d %q", name, status, message, test.status, test.message)
		}
	}
}
