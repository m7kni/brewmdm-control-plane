package retention

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// A retention write is decided by role on a session of the identity provider,
// at any proof age (owner decision P4). A session that no identity proved
// neither passes the write nor makes the console offer it.
func TestRetentionWriteUnderOIDCSessionAuthority(t *testing.T) {
	t.Parallel()
	harness := startTransientRetentionSchema(t)
	background := context.Background()
	ownerID, sessionID := seedRuntimePolicyOwner(background, t, harness, "owner", true)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := harness.MigrationPool().Exec(background, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	run := func() (marked, offered bool, write error) {
		t.Helper()
		ctx := auth.WithStepUpSignal(background)
		tx, err := harness.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(background) }()
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			t.Fatal(err)
		}
		offered = GovernanceWriteAvailable(ctx, tx, auth.Session{ID: sessionID.String(), UserID: ownerID.String(), Scope: auth.GeneralSession}, now)
		if auth.StepUpRequired(ctx) {
			t.Fatal("the read projection marked step-up-required")
		}
		write = RequireGovernanceMutation(ctx, tx, ownerID, sessionID, now)
		return auth.StepUpRequired(ctx), offered, write
	}
	var identity uuid.UUID
	if err := harness.ApplicationPool().QueryRow(background, `SELECT oidc_identity_id FROM sessions WHERE id = $1`, sessionID).Scan(&identity); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE sessions SET oidc_identity_id = NULL WHERE id = $1`, sessionID)
	if marked, offered, write := run(); !errors.Is(write, ErrRuntimePolicyForbidden) || marked || offered {
		t.Fatalf("Owner session without an identity = %v marked=%t offered=%t", write, marked, offered)
	}
	exec(`UPDATE sessions SET oidc_identity_id = $2, fresh_at = clock_timestamp() - interval '30 minutes' WHERE id = $1`, sessionID, identity)
	if marked, offered, write := run(); write != nil || marked || !offered {
		t.Fatalf("OIDC Owner = %v marked=%t offered=%t", write, marked, offered)
	}
	exec(`UPDATE access_assignments SET role = 'operator' WHERE user_id = $1`, ownerID)
	if marked, offered, write := run(); !errors.Is(write, ErrRuntimePolicyForbidden) || marked || offered {
		t.Fatalf("OIDC Operator = %v marked=%t offered=%t", write, marked, offered)
	}
}
