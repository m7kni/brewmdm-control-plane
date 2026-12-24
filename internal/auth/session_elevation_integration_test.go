package auth

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// Elevated mode (#1550 AC7): after a step-up the session reports when its
// window closes, and ending it early makes the next step-up action ask again
// while the session stays signed in.
func TestSessionElevationReportsTheWindowAndEndsItInPlace(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startSSOSessionSchema(t)
	store := NewStore(harness.ApplicationPool())
	credentials, sessionID, _, freshAt, _, _ := seedBrowserSession(ctx, t, harness)
	var userID uuid.UUID
	if err := harness.AdminPool().QueryRow(ctx, `UPDATE sessions SET idle_expires_at = clock_timestamp() + interval '10 minutes' WHERE id = $1 RETURNING user_id`, sessionID).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	stepUp := func(ctx context.Context) error {
		return inStepUpTx(ctx, t, harness, func(ctx context.Context, tx pgx.Tx) error {
			return RequireFreshGeneralSession(ctx, tx, userID, sessionID, databaseNowForTest(ctx, t, tx))
		})
	}

	elevation, err := store.SessionElevation(ctx, credentials.SessionToken, credentials.CSRFToken)
	if err != nil || elevation.Method != StepUpMethodIdentityProvider || elevation.ElevatedUntil == nil || elevation.Window != authz.FreshnessWindow {
		t.Fatalf("fresh session elevation = %#v, %v", elevation, err)
	}
	if remaining := time.Until(*elevation.ElevatedUntil); remaining <= 0 || remaining > authz.FreshnessWindow {
		t.Fatalf("elevated window remaining = %s, want inside (0, %s]", remaining, authz.FreshnessWindow)
	}
	if want := freshAt.Add(browserAuthority().FreshAuthenticationLifetime); !elevation.ElevatedUntil.Equal(want) {
		t.Fatalf("elevation expires at %s, want proof expiry %s", elevation.ElevatedUntil, want)
	}
	if err := stepUp(ctx); err != nil {
		t.Fatalf("elevated session refused a step-up check: %v", err)
	}

	ended, err := store.EndSessionElevation(ctx, credentials.SessionToken, credentials.CSRFToken)
	if err != nil || ended.ElevatedUntil != nil || ended.Method != StepUpMethodIdentityProvider {
		t.Fatalf("ended elevation = %#v, %v", ended, err)
	}
	signal := WithStepUpSignal(ctx)
	if err := stepUp(signal); err == nil || !StepUpRequired(signal) {
		t.Fatalf("step-up check after End now = %v, marked=%t; want a marked refusal", err, StepUpRequired(signal))
	}
	if _, err := store.AuthorizeSession(ctx, credentials.SessionToken, credentials.CSRFToken, GeneralSession); err != nil {
		t.Fatalf("End now signed the session out: %v", err)
	}
	again, err := store.EndSessionElevation(ctx, credentials.SessionToken, credentials.CSRFToken)
	if err != nil || again.ElevatedUntil != nil {
		t.Fatalf("ending an ended window = %#v, %v", again, err)
	}
	if _, err := store.SessionElevation(ctx, credentials.SessionToken, credentials.SessionToken); err == nil {
		t.Fatal("elevation read without the CSRF pair was answered")
	}
}
