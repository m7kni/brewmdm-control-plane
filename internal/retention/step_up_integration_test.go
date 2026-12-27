package retention

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// Owner decision P4 (#1550): retention writes are routine. An Owner whose
// sign-in proof is far older than the freshness window still passes the
// write's own authority check, and nothing is marked
// step-up-required. (Until P4 this test pinned the opposite: an aged proof was
// a step-up refusal.)
func TestRetentionWriteAgedProofIsRoutine(t *testing.T) {
	t.Parallel()
	harness := startTransientRetentionSchema(t)
	ctx := context.Background()
	ownerID, sessionID := seedRuntimePolicyOwner(ctx, t, harness, "owner", false)
	check := func(ctx context.Context) error {
		tx, err := harness.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			t.Fatal(err)
		}
		return RequireGovernanceMutation(ctx, tx, ownerID, sessionID, now)
	}
	signal := auth.WithStepUpSignal(ctx)
	if err := check(signal); err != nil || auth.StepUpRequired(signal) {
		t.Fatalf("aged-proof retention write err=%v, step-up marked=%t; want routine success", err, auth.StepUpRequired(signal))
	}
	// The read projection offers the write whatever the proof age and never
	// marks the read.
	read := auth.WithStepUpSignal(ctx)
	available := func() bool {
		tx, err := harness.ApplicationPool().Begin(read)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		var now time.Time
		if err := tx.QueryRow(read, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			t.Fatal(err)
		}
		return GovernanceWriteAvailable(read, tx, auth.Session{ID: sessionID.String(), UserID: ownerID.String(), Scope: auth.GeneralSession}, now)
	}()
	if !available || auth.StepUpRequired(read) {
		t.Fatalf("aged-proof write availability=%t marked=%t, want offered and unmarked", available, auth.StepUpRequired(read))
	}
	// Routine is not unauthenticated: a role without governance.mutate is
	// still refused, and that refusal is not a step-up.
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, ownerID); err != nil {
		t.Fatal(err)
	}
	demoted := auth.WithStepUpSignal(ctx)
	if err := check(demoted); !errors.Is(err, ErrRuntimePolicyForbidden) || auth.StepUpRequired(demoted) {
		t.Fatalf("operator retention write err=%v, step-up marked=%t; want an unmarked refusal", err, auth.StepUpRequired(demoted))
	}
}
