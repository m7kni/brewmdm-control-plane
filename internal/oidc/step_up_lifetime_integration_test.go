package oidc

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	authpkg "github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// The step-up callback names its session from a cookie and never passes the
// session gate, so it must not elevate a session the configured lifetimes
// ended while the user was at the provider (#1567).
func TestIdentityProviderStepUpRefusesASessionTheLifetimesEnded(t *testing.T) {
	harness := startOIDCSchema(t)
	ctx := context.Background()
	provider := newStepUpProvider(t)
	service := stepUpService(t, harness, provider)
	session := signInForStepUp(t, harness, service, provider)
	use := func(idle, absolute time.Duration, failure error) {
		previous := authpkg.UseGeneralSessionLifetimes(func(context.Context, pgx.Tx) (authpkg.GeneralSessionLifetimes, error) {
			if failure != nil {
				return authpkg.GeneralSessionLifetimes{}, failure
			}
			return authpkg.GeneralSessionLifetimes{Idle: idle, Absolute: absolute}, nil
		})
		t.Cleanup(func() { authpkg.UseGeneralSessionLifetimes(previous) })
	}
	begin := func() (url.Values, string) {
		t.Helper()
		request, err := service.BeginStepUp(ctx, session.UserID, session.ID)
		if err != nil {
			t.Fatalf("BeginStepUp: %v", err)
		}
		return provider.expect(t, request.URL), request.BrowserCorrelation
	}
	age := func(createdAgo, lastSeenAgo time.Duration) {
		t.Helper()
		if _, err := harness.AdminPool().Exec(ctx, `UPDATE sessions
SET fresh_at = clock_timestamp() - interval '1 hour',
    created_at = clock_timestamp() - make_interval(secs => $2),
    last_seen_at = clock_timestamp() - make_interval(secs => $3),
    idle_expires_at = clock_timestamp() - make_interval(secs => $3) + interval '30 minutes',
    absolute_expires_at = clock_timestamp() - make_interval(secs => $2) + interval '12 hours'
WHERE id = $1`, session.ID, createdAgo.Seconds(), lastSeenAgo.Seconds()); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name                    string
		createdAgo, lastSeenAgo time.Duration
		idle, absolute          time.Duration
		failure                 error
	}{
		{"idle 20 minutes under a 5-minute timeout", time.Hour, 20 * time.Minute, 5 * time.Minute, 12 * time.Hour, nil},
		{"10 hours old under a 1-hour lifetime", 10 * time.Hour, time.Minute, 30 * time.Minute, time.Hour, nil},
		{"unreadable lifetimes", time.Hour, time.Minute, 0, 0, errors.New("settings store down")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			age(tc.createdAgo, tc.lastSeenAgo)
			use(30*time.Minute, 12*time.Hour, nil)
			query, correlation := begin()
			use(tc.idle, tc.absolute, tc.failure)
			if err := service.CompleteStepUp(ctx, session.ID, query.Get("state"), "step-up-fresh", correlation); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("step-up of an ended session = %v, want ErrUnavailable", err)
			}
			if proof := stepUpProofAge(t, harness, session.ID); proof < 50*time.Minute {
				t.Fatalf("step-up of an ended session moved its proof (age %s)", proof)
			}
			use(30*time.Minute, 12*time.Hour, nil)
			query, correlation = begin()
			if err := service.CompleteStepUp(ctx, session.ID, query.Get("state"), "step-up-fresh", correlation); err != nil {
				t.Fatalf("step-up of a live session: %v", err)
			}
			if proof := stepUpProofAge(t, harness, session.ID); proof > time.Minute {
				t.Fatalf("step-up of a live session left its proof %s old", proof)
			}
		})
	}
}
