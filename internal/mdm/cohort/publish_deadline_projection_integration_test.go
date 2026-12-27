package cohort

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

func deadlinePolicyKeys(policies []updateenforcement.Policy) []string {
	keys := make([]string, 0, len(policies))
	for _, p := range policies {
		keys = append(keys, p.EnrolmentID+"|"+p.Source+"|"+string(p.Payload))
	}
	sort.Strings(keys)
	return keys
}

// The early budget refusal is only sound if its projection is byte-exact: a
// longer projection would refuse a publication the real read accepts.
func TestPublishDeadlineProjectionMatchesThePostWriteRead(t *testing.T) {
	t.Parallel()
	s, _, o, _, _ := publicationFixture(t)
	workload := uuid.NewString()
	publish := func(source uuid.UUID, wantPolicies int, roles ...string) {
		t.Helper()
		proposal := updateProposal(source, roles...)
		proposal.ID = workload
		preview, err := s.Preview(t.Context(), o, Request{Workloads: []Proposal{proposal}})
		if err != nil || !preview.Publishable {
			t.Fatalf("preview: %+v %v", preview, err)
		}
		var raw []byte
		if err = s.pool.QueryRow(t.Context(), `SELECT decisions FROM mdm_cohort_previews WHERE id=$1`, preview.ID).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var original captured
		if err = json.Unmarshal(raw, &original); err != nil {
			t.Fatal(err)
		}
		var ids []uuid.UUID
		for _, d := range original.Devices {
			if canonicalid.Valid(d.EnrolmentID) {
				ids = append(ids, uuid.MustParse(d.EnrolmentID))
			}
		}
		tx, err := s.pool.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		before, err := updateenforcement.Read(t.Context(), tx, ids)
		_ = tx.Rollback(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		want := deadlinePolicyKeys(projectPublishedDeadlineState(before, original.Bodies, original.Decisions).Policies)
		if len(want) != wantPolicies {
			t.Fatalf("projected policies = %d, want %d: %v", len(want), wantPolicies, want)
		}
		compared := errors.New("post-write read was not compared")
		s.beforeFence = func(ctx context.Context, tx pgx.Tx) error {
			after, readErr := updateenforcement.Read(ctx, tx, ids)
			if readErr != nil {
				return readErr
			}
			if got := deadlinePolicyKeys(after.Policies); !reflect.DeepEqual(got, want) {
				t.Errorf("post-write policies differ from the projection:\n got %v\nwant %v", got, want)
			}
			compared = nil
			return nil
		}
		defer func() { s.beforeFence = nil }()
		if _, err = s.Publish(t.Context(), o, preview.ID, ""); err != nil {
			t.Fatal(err)
		}
		if compared != nil {
			t.Fatal(compared)
		}
	}
	first := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.projection.first", enforcementPayload("27.1", "2026-12-01T18:00:00"))
	publish(first, 1, "server")
	earlier := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.projection.earlier", enforcementPayload("27.1", "2026-11-30T18:00:00"))
	publish(earlier, 1, "server")
	publish(earlier, 0, "laptop")
}

func TestCheckReadBudgetRefusesOnlyAboveTheAggregateLimit(t *testing.T) {
	t.Parallel()
	limits, err := adminapi.CohortLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	limit := int(limits.ResponseBytes) // #nosec G115 -- the published limit is 8 MiB.
	floor := updateenforcement.Floor{EnrolmentID: uuid.NewString(), Version: "27.1", Deadline: "2026-12-01T18:00:00"}
	floorBytes := len(floor.EnrolmentID) + len(floor.Version) + len(floor.Deadline)
	at := updateenforcement.State{Policies: []updateenforcement.Policy{{Payload: make(json.RawMessage, limit-floorBytes)}}, Floors: []updateenforcement.Floor{floor}}
	if err = updateenforcement.CheckReadBudget(at); err != nil {
		t.Fatalf("state exactly at the budget: %v", err)
	}
	over := updateenforcement.State{Policies: []updateenforcement.Policy{{Payload: make(json.RawMessage, limit-floorBytes+1)}}, Floors: []updateenforcement.Floor{floor}}
	if err = updateenforcement.CheckReadBudget(over); !errors.Is(err, updateenforcement.ErrContinuityUnreadable) {
		t.Fatalf("state one byte over the budget: %v", err)
	}
}
