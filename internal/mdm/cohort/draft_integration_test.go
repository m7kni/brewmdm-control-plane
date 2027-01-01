package cohort

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

func TestDraftImpactBeforeSaving(t *testing.T) {
	s, h, owner, request, id := publicationFixture(t)
	ctx := t.Context()
	proposal := &request.Workloads[0]
	proposal.IncludeGroups = []string{groups.AllMacOSDevices}
	stored := proposal.SourceID
	proposal.SourceID = uuid.NewString()
	draft := Draft{PayloadType: "com.apple.activation.simple", Keys: []string{"StandardConfigurations"}}
	if _, err := s.DraftImpact(ctx, cohortSession(t, h, "operator"), request, draft); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator draft impact: %v", err)
	}
	check := func(delta Delta) {
		t.Helper()
		result, err := s.DraftImpact(ctx, owner, request, draft)
		if err != nil || len(result.Targets) != 1 || result.Targets[0].ID != id.String() || result.Targets[0].Reason != "" || result.Targets[0].Delta != delta {
			t.Fatalf("want %s, got %+v, %v", delta, result, err)
		}
	}
	check(Add)
	var endpoint uuid.UUID
	if err := s.pool.QueryRow(ctx, `SELECT agent_device_id FROM mdm_agent_device_correlations JOIN mdm_enrolments USING(device_channel_id) WHERE mdm_enrolments.id=$1`, id).Scan(&endpoint); err != nil {
		t.Fatal(err)
	}
	proposal.IncludeGroups = []string{staticGroup(t, s.pool, owner, "Draft ring", []uuid.UUID{endpoint})}
	check(Add)
	var count int
	if err := s.pool.QueryRow(ctx, "SELECT count(*) FROM mdm_cohort_previews").Scan(&count); err != nil || count != 0 {
		t.Fatalf("draft issued receipt: %d, %v", count, err)
	}
	proposal.SourceID = stored
	acceptRegression(t, s, owner, request, "")
	check(Unchanged)
	draft.Changed = true
	check(Change)
	proposal.Roles = []string{"laptop"}
	check(Withdraw)
	proposal.Roles = nil
	draft.PayloadType = "com.apple.unknown"
	result, err := s.DraftImpact(ctx, owner, request, draft)
	if err != nil || len(result.Targets) != 1 || result.Targets[0].Reason == "" {
		t.Fatalf("unsupported target %+v %v", result, err)
	}
}

func TestDraftImpactExplainsUnenrolledMacs(t *testing.T) {
	h := cohortDB(t)
	owner := cohortSession(t, h, "owner")
	ctx := t.Context()
	s, err := NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	endpoint := uuid.New()
	if _, err := s.pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,platform,homebrew_prefix,enrollment_approving_owner_user_id,created_at) VALUES($1,'Synthetic draft Mac','test','active','macos','/opt/homebrew',$2,clock_timestamp())`, endpoint, owner.UserID); err != nil {
		t.Fatal(err)
	}
	group := staticGroup(t, s.pool, owner, "Unenrolled", []uuid.UUID{endpoint})
	draft := Draft{PayloadType: "com.apple.loginwindow"}
	request := Request{Workloads: []Proposal{{Workload: Workload{ID: uuid.NewString(), Kind: ProfileWorkload}, SourceID: uuid.NewString()}}}
	for _, selector := range []string{group, groups.AllMacOSDevices} {
		request.Workloads[0].IncludeGroups = []string{selector}
		if _, err := s.DraftImpact(ctx, cohortSession(t, h, "operator"), request, draft); !errors.Is(err, ErrForbidden) {
			t.Fatalf("operator read unenrolled Macs: %v", err)
		}
		result, err := s.DraftImpact(ctx, owner, request, draft)
		if err != nil || len(result.Targets) != 1 || result.Targets[0].ID != endpoint.String() || result.Targets[0].Reason != "This group assignment requires a Mac device enrolment." || result.Targets[0].Delta != Unchanged {
			t.Fatalf("missing unenrolled Mac for %s: %+v %v", selector, result, err)
		}
	}
	request.Workloads[0].ExcludeGroups = []string{group}
	result, err := s.DraftImpact(ctx, owner, request, draft)
	if err != nil || len(result.Targets) != 0 {
		t.Fatalf("excluded endpoint remains: %+v %v", result, err)
	}
}
