package catalogue

import (
	"errors"
	"fmt"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/policy"
)

func TestCatalogueActivationErrorMapsPolicyFailuresToAdminStates(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct{ in, want error }{
		"forbidden":          {policy.ErrActivationForbidden, ErrForbidden},
		"conflict":           {policy.ErrActivationConflict, ErrConflict},
		"publish conflict":   {policy.ErrPublishConflict, ErrConflict},
		"invalid activation": {fmt.Errorf("publish: %w", policy.ErrActivationInvalid), ErrConflict},
		"unknown":            {errors.New("database down"), ErrUnavailable},
	} {
		if got := catalogueActivationError(test.in); !errors.Is(got, test.want) {
			t.Errorf("%s: got %v, want %v", name, got, test.want)
		}
	}
}
