package pkgcatalogue_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
)

// An old selection can reach preview directly after the list of choices changes.
func TestDefinitionAttemptIsNotARolloutAppSource(t *testing.T) {
	t.Parallel()
	f := newDefinitionEvidenceFixture(t)
	service, err := cohort.NewService(f.h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []uuid.UUID{uuid.New(), f.attempt} {
		_, err := service.Preview(f.ctx, f.owner, cohort.Request{Workloads: []cohort.Proposal{{
			Workload: cohort.Workload{ID: uuid.NewString(), Kind: cohort.AppWorkload, Roles: []string{"server"}},
			SourceID: id.String(),
		}}})
		if !errors.Is(err, pgx.ErrNoRows) {
			t.Fatalf("preview of unavailable app source: got %v, want no rows", err)
		}
	}
}
