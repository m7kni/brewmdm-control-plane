package localadmin_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/localadmin"
)

// #1550 and the Codex finding on #1635: a local administrator password
// rotation is a recovery-key change, so an aged proof is refused as
// step-up-required (the console prompts in place), and once the session's
// proof has moved to now the same request gets past authority.
func TestLocalAdminRotationAgedProofIsAStepUpRefusal(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := context.Background()
	session := x.session(t, "owner")
	x.exec(t, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '30 minutes' WHERE id=$1`, session.ID)
	signal := auth.WithStepUpSignal(ctx)
	if _, err := x.service.RequestRotation(signal, session, uuid.New(), "local-admin-step-up-key"); !errors.Is(err, localadmin.ErrForbidden) || !auth.StepUpRequired(signal) {
		t.Fatalf("aged-proof rotation err=%v, step-up marked=%t", err, auth.StepUpRequired(signal))
	}
	x.exec(t, `UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, session.ID)
	signal = auth.WithStepUpSignal(ctx)
	if _, err := x.service.RequestRotation(signal, session, uuid.New(), "local-admin-step-up-key"); errors.Is(err, localadmin.ErrForbidden) || auth.StepUpRequired(signal) {
		t.Fatalf("rotation after the step-up err=%v, want past authority", err)
	}
}
