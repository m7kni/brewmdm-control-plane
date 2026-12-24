package layercompose

import (
	"context"
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

func TestLayerClaimRevisionChangeBetweenSnapshotAndAuthorityLocksRetries(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	e := layerEnrolment(t, h)
	session := layerSession(t, h, "operator")
	a := NewAuthoring(h.ApplicationPool(), nil, nil)
	original, err := a.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "absence", AbsentKeys: []string{"opaque/profile/com.example.claim"}}, "claim-fence-create-key")
	if err != nil {
		t.Fatal(err)
	}
	worker := NewWorker(h.ApplicationPool(), (*profiles.PostgresStore)(nil), nil)
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	claims, err := worker.loadClaims(ctx, tx, e, nil, "none")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Revise(ctx, session, original.AssignmentID, RevisionInput{State: "retracted"}, "claim-fence-retract-key"); err != nil {
		t.Fatal(err)
	}
	if err := worker.lockAndVerifyClaims(ctx, tx, claims); !errors.Is(err, ErrStaleLayerClaims) {
		t.Fatalf("stale revision accepted after S7: %v", err)
	}
}
