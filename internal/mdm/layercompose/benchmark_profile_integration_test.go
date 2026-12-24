package layercompose

import (
	"context"
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/benchmark"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

// The configuration a shipped security benchmark renders (#370) is one the
// existing group assignment takes as it is, under the assignment's own
// authority. An assignment without that authority is refused.
func TestLayerGroupAssignmentTakesTheBenchmarkConfiguration(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	releases, refused := benchmark.Published()
	if len(refused) != 0 {
		t.Fatalf("a shipped benchmark was refused: %+v", refused)
	}
	raw, err := releases[0].Revision.Profile(releases[0].Title)
	if err != nil {
		t.Fatal(err)
	}
	validator, err := profiles.NewValidator(16 << 20)
	if err != nil {
		t.Fatal(err)
	}
	admin := layerSession(t, h, "admin")
	a := NewAuthoring(h.ApplicationPool(), validator, nil)
	group := layerGroup(t, h, admin)
	// A group takes profile assignments once it has a priority, as any other.
	if _, err := a.SetGroupPriority(ctx, layerSession(t, h, "operator"), group, 10, "benchmark-group-priority"); err != nil {
		t.Fatal(err)
	}
	input := AssignmentInput{SelectorKind: "group", GroupID: group, DisplayName: releases[0].Title, ProfileRaw: raw}
	if _, err := a.Create(ctx, layerSession(t, h, "auditor"), input, "benchmark-configuration-auditor"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("an auditor assigning the configuration = %v", err)
	}
	created, err := a.Create(ctx, layerSession(t, h, "operator"), input, "benchmark-configuration-operator")
	if err != nil || created.Revision != 1 {
		t.Fatalf("Create = %+v, %v", created, err)
	}
	var identifier string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT profile.profile_identifier FROM mdm_layer_assignment_revisions revision JOIN mdm_profiles profile ON profile.id = revision.profile_id WHERE revision.assignment_id = $1`, created.AssignmentID).Scan(&identifier); err != nil {
		t.Fatal(err)
	}
	if identifier != "com.brewmdm.benchmark.800-53r5-moderate-macos-27-0" {
		t.Fatalf("profile identifier = %s", identifier)
	}
}
