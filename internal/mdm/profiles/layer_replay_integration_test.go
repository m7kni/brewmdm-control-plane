package profiles

import (
	"context"
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

func TestDirectReplayRefusesAssignmentAfterLayerAdoption(t *testing.T) {
	t.Parallel()
	h := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, h)
	enrolment := seedProfileDeliveryTarget(ctx, t, h)
	store := NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender())
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	const key = "direct-replay-layer-adopted"
	first, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolment_queue SET state='parked',parked_at=clock_timestamp(),park_reason='test' WHERE id IN(SELECT queue_id FROM mdm_profile_command_ownership WHERE assignment_id=$1)`, first.AssignmentID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_profile_assignments SET desired_present=false,desired_profile_id=NULL,transition_state='absent' WHERE id=$1`, first.AssignmentID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_profile_assignments SET owner='layer',layer_generation=1 WHERE id=$1`, first.AssignmentID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), key); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale direct receipt replayed on layer-owned row: %v", err)
	}
}
