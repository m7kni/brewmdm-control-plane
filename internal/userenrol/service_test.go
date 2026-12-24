package userenrol

import (
	"errors"
	"testing"
)

func TestPortalRequiresIdentityAuthority(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.config.Authority = nil
	if _, err := New(f.config); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("portal without startup-bound authority: %v", err)
	}
}
